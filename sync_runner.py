#!/usr/bin/env python3
"""
Neutral Asset Sync Runner
Reads all endpoints and credentials strictly from environment secrets.
"""

import base64
import hashlib
import hmac
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone

import boto3
import requests
from botocore.client import Config
from cryptography.hazmat.primitives import padding as crypto_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

CHUNK_SIZE = 50 * 1024 * 1024  # 50 MB resumable upload chunk
WORK_ROOT = "/tmp/asset_sync_work"


def log(msg: str):
    print(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {msg}", flush=True)


def run_cmd(cmd, timeout=None, check=True):
    res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=timeout)
    if check and res.returncode != 0:
        raise RuntimeError(f"Command failed ({res.returncode}): {res.stderr[-400:]}")
    return res.stdout


def post_callback(cb_url: str, secret: str, payload: dict):
    if not cb_url:
        return None
    headers = {"Content-Type": "application/json", "x-pipeline-secret": secret}
    for attempt in range(3):
        try:
            r = requests.post(cb_url, json=payload, headers=headers, timeout=30)
            if 200 <= r.status_code < 300:
                return r.json()
            log(f"Callback HTTP {r.status_code}: {r.text[:200]}")
        except Exception as e:
            log(f"Callback attempt {attempt + 1} warning: {e}")
        time.sleep(2 * (attempt + 1))
    return None


def get_drive_token(client_id: str, client_secret: str, refresh_token: str) -> str:
    for attempt in range(5):
        try:
            r = requests.post(
                "https://oauth2.googleapis.com/token",
                data={
                    "client_id": client_id,
                    "client_secret": client_secret,
                    "refresh_token": refresh_token,
                    "grant_type": "refresh_token",
                },
                timeout=30,
            )
            if r.status_code == 200:
                return r.json()["access_token"]
            log(f"Token refresh HTTP {r.status_code}: {r.text[:160]}")
        except Exception as e:
            log(f"Token refresh attempt {attempt + 1} error: {e}")
        time.sleep(min(20, 2 ** attempt))
    raise RuntimeError("Failed to refresh storage token after retries")


def _extract_fid(url: str):
    m = re.search(r"/file/d/([^/?#]+)", url or "")
    if m:
        return m.group(1)
    m = re.search(r"[?&]id=([^&]+)", url or "")
    return m.group(1) if m else None


def _decrypt_aes(token_b64: str, key_str: str) -> str:
    raw = base64.b64decode(token_b64)
    iv, ct = raw[:16], raw[16:]
    key = hashlib.sha256(key_str.encode()).digest()
    dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    padded = dec.update(ct) + dec.finalize()
    unp = crypto_padding.PKCS7(128).unpadder()
    return (unp.update(padded) + unp.finalize()).decode()


def _fetch_via_proxy(fid: str, target: str, worker_url: str):
    if not worker_url:
        raise RuntimeError("no worker URL")
    secret = hashlib.sha256(f"{fid}:proxy_salt".encode()).hexdigest()[:16]
    ts = int(time.time())
    sig = hmac.new(secret.encode(), f"{fid}:{ts}".encode(), hashlib.sha256).hexdigest()
    url = f"{worker_url.rstrip('/')}/dl/{fid}?ts={ts}&sig={sig}"
    with requests.get(url, stream=True, timeout=(20, 120)) as r:
        r.raise_for_status()
        with open(target, "wb") as f:
            for chunk in r.iter_content(chunk_size=1024 * 1024):
                if chunk:
                    f.write(chunk)


def _fetch_via_drive_api(fid: str, target: str, token: str):
    url = f"https://www.googleapis.com/drive/v3/files/{fid}?alt=media&supportsAllDrives=true"
    with requests.get(url, headers={"Authorization": f"Bearer {token}"}, stream=True, timeout=(20, 120)) as r:
        r.raise_for_status()
        with open(target, "wb") as f:
            for chunk in r.iter_content(chunk_size=1024 * 1024):
                if chunk:
                    f.write(chunk)


def download_source(job: dict, work_dir: str, client_id: str, client_secret: str) -> str:
    target = os.path.join(work_dir, "input")
    url = job.get("source_url") or ""
    fid = _extract_fid(url)
    dl_worker = (job.get("dl_worker_url") or "").strip()
    refresh_token = (job.get("drive_refresh_token") or "").strip()

    for attempt in range(3):
        try:
            if os.path.exists(target):
                os.remove(target)
            if fid:
                try:
                    if dl_worker:
                        log(f"Downloading source via edge node (attempt {attempt + 1})...")
                        _fetch_via_proxy(fid, target, dl_worker)
                    else:
                        raise RuntimeError("skip proxy")
                except Exception as pe:
                    log(f"Edge node fallback ({pe}); downloading via storage API...")
                    token = get_drive_token(client_id, client_secret, refresh_token)
                    _fetch_via_drive_api(fid, target, token)
            elif re.match(r"^https?://", url):
                log(f"Downloading direct source via aria2c (attempt {attempt + 1})...")
                run_cmd([
                    "aria2c", "-x", "16", "-s", "16", "-k", "1M",
                    "--check-certificate=false", "--file-allocation=none",
                    "--console-log-level=error", "-d", work_dir, "-o", "input", url,
                ])
            else:
                raise RuntimeError("Unsupported source URL")

            if not os.path.isfile(target) or os.path.getsize(target) < 100_000:
                raise RuntimeError("Downloaded file missing or too small")
            with open(target, "rb") as f:
                hdr = f.read(32).lower()
            if b"<html" in hdr or b"<!doctype" in hdr:
                raise RuntimeError("Downloaded HTML instead of binary media")
            return target
        except Exception as e:
            log(f"Download attempt {attempt + 1} failed: {e}")
            if attempt == 2:
                raise
            time.sleep(5 * (attempt + 1))
    raise RuntimeError("Download failed")


def probe_media(src: str) -> dict:
    out = run_cmd([
        "ffprobe", "-v", "quiet", "-print_format", "json",
        "-show_streams", "-show_format", src,
    ])
    return json.loads(out)


def parse_fps(stream: dict) -> float:
    fr = stream.get("avg_frame_rate") or stream.get("r_frame_rate") or "24/1"
    try:
        num, den = fr.split("/")
        return float(num) / float(den) if float(den) else 24.0
    except Exception:
        return 24.0


def extract_hevc_codec_string(mp4_path: str, level: int = 120) -> str:
    try:
        data = open(mp4_path, "rb").read(2 * 1024 * 1024)
        idx = data.find(b"hvcC")
        if idx >= 4:
            box = data[idx + 4: idx + 28]
            if len(box) >= 13:
                cfg_ver = box[0]
                if cfg_ver == 1:
                    b1 = box[1]
                    space = (b1 >> 6) & 0x3
                    tier = (b1 >> 5) & 0x1
                    profile_idc = b1 & 0x1F
                    compat = struct.unpack(">I", box[2:6])[0]
                    constraint = box[6:12]
                    level_idc = box[12] or level
                    space_ch = {0: "", 1: "A", 2: "B", 3: "C"}.get(space, "")
                    tier_ch = "H" if tier else "L"
                    # Reverse bit order in compat flags as required by RFC 6381
                    rev = int(f"{compat:032b}"[::-1], 2)
                    c_bytes = []
                    for b in reversed(constraint):
                        if b != 0 or c_bytes:
                            c_bytes.append(f"{b:02X}")
                    c_str = ".".join(reversed(c_bytes)) or "90"
                    return f"hvc1.{space_ch}{profile_idc}.{rev:X}.{tier_ch}{level_idc}.{c_str}"
    except Exception:
        pass
    return f"hvc1.1.6.L{level or 120}.90"


def _clean_prefix(title: str) -> str:
    p = re.sub(r"^[a-z0-9.-]+\.(com|net|org|top|xyz|io)\s*[-_.]*\s*", "", title or "", flags=re.I)
    p = re.sub(r"\.(mp4|mkv|avi|webm|mov|flv|wmv|ts|m4v)$", "", p, flags=re.I)
    p = re.sub(r"[^\w.-]", "_", p)
    p = re.sub(r"_+", "_", p).strip("._")
    if not p:
        return "shot"
    return p[:40].rstrip("._")


def _cleanup_remote_shots(endpoint: str, api_key: str, folder_uid: str):
    try:
        r = requests.get(
            f"{endpoint}?action=folder&id={folder_uid}",
            headers={"X-API-Key": api_key},
            timeout=20,
        )
        if r.status_code != 200:
            return
        for im in (r.json().get("images") or []):
            code = im.get("short_code")
            orig = str(im.get("original_name") or "")
            if code and re.search(r"_shot_\d+\.[a-z0-9]+$", orig, re.I):
                requests.get(
                    f"{endpoint}?action=delete&code={code}",
                    headers={"X-API-Key": api_key},
                    timeout=15,
                )
    except Exception:
        pass


def send_img_callback(job: dict, folder_uid: str, up_json: dict, expected_count: int):
    cb_url = (job.get("img_callback_url") or "").strip()
    if not cb_url or not cb_url.lower().startswith(("http://", "https://")):
        return
    cb_key = (job.get("img_callback_key") or "").strip()
    embed_id = (job.get("short_code") or job["video_id"]).strip()
    raw_imgs = up_json.get("images") or []
    norm_imgs = []
    for im in raw_imgs:
        norm_imgs.append({
            "short_code": im.get("short_code"),
            "filename": im.get("filename"),
            "original_name": im.get("original_name"),
            "direct_url": im.get("direct_url") or im.get("direct_link") or "",
            "thumb_url": im.get("thumb_url") or "",
            "view_url": im.get("view_url") or "",
            "width": im.get("width"),
            "height": im.get("height"),
            "file_size": im.get("file_size"),
        })
    payload = {
        "event": "catimages.uploaded",
        "embed_id": embed_id,
        "shortCode": embed_id,
        "video_id": job["video_id"],
        "title": job.get("title") or "",
        "mhb_backup_id": job.get("backup_id"),
        "image_folder_id": folder_uid,
        "imageFolderId": folder_uid,
        "total_uploaded": int(up_json.get("total_uploaded") or len(norm_imgs)),
        "expected_count": int(expected_count),
        "images": norm_imgs,
        "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    }
    headers = {"Content-Type": "application/json", "User-Agent": "Asset-Sync-Webhook/1.0"}
    if cb_key:
        headers["Authorization"] = f"Bearer {cb_key}"
        headers["X-API-Key"] = cb_key
    for attempt in range(2):
        try:
            r = requests.post(cb_url, json=payload, headers=headers, timeout=15)
            if 200 <= r.status_code < 300:
                log(f"Image callback sent ({embed_id}) -> HTTP {r.status_code}")
                return
        except Exception:
            pass
        time.sleep(2)


def generate_posters_and_shots(job: dict, src: str, duration: float, work_dir: str):
    num_frames = 25
    start_t = max(duration * 0.08, 10.0) if duration > 120 else (max(duration * 0.05, 1.0) if duration > 10 else 0.0)
    end_t = duration * 0.85 if duration > 120 else (duration * 0.90 if duration > 10 else duration)
    interval = (end_t - start_t) / (num_frames - 1) if num_frames > 1 else 0

    frames = []
    for i in range(num_frames):
        t = start_t + interval * i
        fp = os.path.join(work_dir, f"_pf_{i:02d}.jpg")
        try:
            subprocess.run(
                ["ffmpeg", "-y", "-ss", str(t), "-i", src, "-vframes", "1", "-q:v", "2",
                 "-vf", "scale='min(1280,iw)':-2", fp],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30,
            )
            if os.path.exists(fp) and os.path.getsize(fp) > 100:
                frames.append(fp)
        except Exception:
            pass

    if len(frames) < 5:
        return None, None

    max_shots = 8
    if len(frames) <= max_shots:
        shot_frames = list(frames)
    else:
        shot_frames = [frames[round(k * (len(frames) - 1) / (max_shots - 1))] for k in range(max_shots)]

    while len(frames) < num_frames:
        frames.append(frames[-1])

    poster_path = os.path.join(work_dir, "poster.jpg")
    inputs, f_ins = [], []
    for i, fp in enumerate(frames[:num_frames]):
        inputs += ["-i", fp]
        f_ins.append(f"[{i}:v]")
    fc = "".join(f_ins) + f"concat=n={num_frames}:v=1:a=0[v];[v]tile=5x5:padding=4:margin=4:color=black,scale=1600:-2"
    run_cmd(["ffmpeg", "-y"] + inputs + ["-filter_complex", fc, "-vframes", "1", "-q:v", "3", poster_path], timeout=120)

    # Upload 8 shots to image storage
    folder_uid = (job.get("image_folder_id") or "").strip()
    img_endpoint = (os.environ.get("SYNC_IMG_ENDPOINT") or "").strip()
    img_key = (os.environ.get("SYNC_IMG_API_KEY") or "").strip()
    if img_endpoint and img_key:
        try:
            headers = {"X-API-Key": img_key}
            title = job.get("title") or "Thumbnails"
            if folder_uid:
                _cleanup_remote_shots(img_endpoint, img_key, folder_uid)
            else:
                cr = requests.post(
                    f"{img_endpoint}?action=create_folder",
                    data={"name": title, "description": f"Snapshots for {title}", "is_public": 0},
                    headers=headers, timeout=25,
                )
                if cr.status_code == 200:
                    rj = cr.json()
                    folder_uid = str(rj.get("folder", {}).get("uid") or rj.get("uid") or "").strip()

            if folder_uid:
                prefix = _clean_prefix(title)
                open_fps, files = [], []
                for idx, fp in enumerate(shot_frames):
                    if os.path.exists(fp):
                        f = open(fp, "rb")
                        open_fps.append(f)
                        files.append(("images[]", (f"{prefix}_shot_{idx + 1:02d}.jpg", f, "image/jpeg")))
                try:
                    up_res = requests.post(
                        f"{img_endpoint}?action=upload",
                        data={"folder_id": folder_uid},
                        files=files, headers=headers, timeout=90,
                    )
                    if up_res.status_code == 200:
                        up_json = up_res.json()
                        if int(up_json.get("total_uploaded") or 0) >= len(shot_frames):
                            send_img_callback(job, folder_uid, up_json, len(shot_frames))
                finally:
                    for f in open_fps:
                        try:
                            f.close()
                        except Exception:
                            pass
        except Exception as ie:
            log(f"Image snapshot upload warning: {ie}")

    for fp in set(frames):
        try:
            os.remove(fp)
        except Exception:
            pass

    # Upload R2 poster collage
    thumb_url = None
    r2_acc = (os.environ.get("SYNC_R2_ACCOUNT_ID") or "").strip()
    r2_ak = (os.environ.get("SYNC_R2_ACCESS_KEY") or "").strip()
    r2_sk = (os.environ.get("SYNC_R2_SECRET_KEY") or "").strip()
    r2_bucket = (os.environ.get("SYNC_R2_BUCKET") or "").strip()
    r2_pub = (os.environ.get("SYNC_R2_PUBLIC_URL") or "").strip()
    if r2_acc and r2_ak and r2_sk and r2_bucket and os.path.isfile(poster_path):
        s3 = boto3.client(
            "s3",
            endpoint_url=f"https://{r2_acc}.r2.cloudflarestorage.com",
            aws_access_key_id=r2_ak,
            aws_secret_access_key=r2_sk,
            config=Config(signature_version="s3v4"),
            region_name="auto",
        )
        folder = job.get("short_code") or job["video_id"]
        def_key = f"posters/{folder}/default_collage.jpg"
        p_key = f"posters/{folder}/poster.jpg"
        s3.upload_file(Filename=poster_path, Bucket=r2_bucket, Key=def_key, ExtraArgs={"ContentType": "image/jpeg"})
        s3.upload_file(Filename=poster_path, Bucket=r2_bucket, Key=p_key, ExtraArgs={"ContentType": "image/jpeg"})
        thumb_url = f"{r2_pub.rstrip('/')}/{def_key}" if r2_pub else f"https://{r2_bucket}.r2.cloudflarestorage.com/{def_key}"
        try:
            os.remove(poster_path)
        except Exception:
            pass

    return thumb_url, folder_uid


def find_default_hindi_index(audios: list) -> int:
    for i, a in enumerate(audios):
        lang = (a.get("language") or "").lower()
        lbl = (a.get("label") or "").lower()
        if lang in ("hin", "hi", "hindi") or "hindi" in lbl or "hin" in lbl:
            return i
    return 0


def build_hls_stream(src: str, probe: dict, outdir: str):
    os.makedirs(os.path.join(outdir, "subs"), exist_ok=True)
    streams = probe.get("streams", [])
    fmt = probe.get("format", {})
    v_stream = next((s for s in streams if s.get("codec_type") == "video" and not (s.get("disposition") or {}).get("attached_pic")), None)
    if not v_stream:
        raise RuntimeError("No video stream found")

    audios = [s for s in streams if s.get("codec_type") == "audio"]
    if not audios:
        raise RuntimeError("No audio stream found")

    subs = [s for s in streams if s.get("codec_type") == "subtitle"]
    width = int(v_stream.get("width") or 1280)
    height = int(v_stream.get("height") or 720)
    fps = parse_fps(v_stream)
    duration = float(fmt.get("duration") or v_stream.get("duration") or 0)
    vcodec = (v_stream.get("codec_name") or "").lower()
    pix_fmt = (v_stream.get("pix_fmt") or "").lower()
    is_10bit = "10" in pix_fmt or "10" in str(v_stream.get("bits_per_raw_sample") or "")
    is_hevc = vcodec in ("hevc", "h265")
    is_supported_copy = vcodec in ("h264", "hevc", "h265")
    need_transcode = (not is_supported_copy) or (vcodec == "h264" and is_10bit)

    v_m3u8 = os.path.join(outdir, "video.m3u8")
    v_m4s = os.path.join(outdir, "video.m4s")
    is_1080p = height >= 900 or width >= 1600

    if need_transcode:
        bitrate_k = 2400 if is_1080p else (1400 if (height >= 600 or width >= 1100) else 800)
        gop = max(24, int(round(fps * 12)))
        run_cmd([
            "ffmpeg", "-y", "-err_detect", "ignore_err", "-fflags", "+genpts+discardcorrupt",
            "-i", src, "-map", f"0:{v_stream['index']}", "-an",
            "-hls_time", "12", "-hls_playlist_type", "vod",
            "-hls_segment_type", "fmp4", "-hls_flags", "single_file",
            "-hls_fmp4_init_filename", "video.m4s",
            "-hls_segment_filename", v_m4s,
            "-c:v", "libx264", "-pix_fmt", "yuv420p", "-profile:v", "high", "-level:v", "4.1",
            "-preset", "veryfast", "-threads", "0", "-b:v", f"{bitrate_k}k",
            "-maxrate", f"{int(bitrate_k * 1.25)}k", "-bufsize", f"{bitrate_k * 2}k",
            "-g", str(gop), "-keyint_min", str(gop), "-sc_threshold", "0",
            "-f", "hls", v_m3u8,
        ])
        video_codecs = f"{'avc1.640028' if is_1080p else 'avc1.64001f'},mp4a.40.2"
    else:
        cmd = [
            "ffmpeg", "-y", "-err_detect", "ignore_err", "-fflags", "+genpts+discardcorrupt",
            "-i", src, "-map", f"0:{v_stream['index']}", "-an",
            "-hls_time", "12", "-hls_playlist_type", "vod",
            "-hls_segment_type", "fmp4", "-hls_flags", "single_file",
            "-hls_fmp4_init_filename", "video.m4s",
            "-hls_segment_filename", v_m4s,
            "-c:v", "copy",
        ]
        if is_hevc:
            cmd += ["-tag:v", "hvc1"]
        cmd += ["-f", "hls", v_m3u8]
        run_cmd(cmd)
        if is_hevc:
            hevc_tag = extract_hevc_codec_string(v_m4s, int(v_stream.get("level") or 120))
            video_codecs = f"{hevc_tag},mp4a.40.2"
        else:
            video_codecs = f"{'avc1.640028' if is_1080p else 'avc1.64001f'},mp4a.40.2"

    # Build audio tracks
    audio_tracks = []
    for idx, a in enumerate(audios):
        tags = a.get("tags") or {}
        lang = (tags.get("language") or "und").lower()
        title_lbl = tags.get("title") or tags.get("handler_name") or lang.upper()
        a_m3u8 = os.path.join(outdir, f"audio{idx}.m3u8")
        a_m4s = os.path.join(outdir, f"audio{idx}.m4s")
        run_cmd([
            "ffmpeg", "-y", "-err_detect", "ignore_err", "-fflags", "+genpts+discardcorrupt",
            "-i", src, "-map", f"0:{a['index']}",
            "-hls_time", "12", "-hls_playlist_type", "vod",
            "-hls_segment_type", "fmp4", "-hls_flags", "single_file",
            "-hls_fmp4_init_filename", f"audio{idx}.m4s",
            "-hls_segment_filename", a_m4s,
            "-vn", "-af", "aresample=async=1:first_pts=0",
            "-c:a", "aac", "-b:a", "128k", "-ac", "2", "-ar", "48000",
            "-f", "hls", a_m3u8,
        ])
        audio_tracks.append({
            "index": idx,
            "code": f"audio{idx}",
            "language": lang,
            "label": str(title_lbl)[:60],
            "codec": "aac",
            "bitrate": 128000,
            "channels": 2,
        })

    # Extract text subtitles
    bitmap_codecs = {"hdmv_pgs_subtitle", "dvd_subtitle", "dvb_subtitle", "pgssub"}
    sub_tracks = []
    used_codes = set()
    for idx, s in enumerate(subs):
        sc = (s.get("codec_name") or "").lower()
        tags = s.get("tags") or {}
        lang = (tags.get("language") or "und").lower()
        lbl = tags.get("title") or lang.upper()
        if sc in bitmap_codecs:
            sub_tracks.append({"language": lang, "label": str(lbl)[:60], "source": "bitmap"})
            continue
        code = lang[:3] or f"s{idx}"
        n = 1
        while code in used_codes:
            code = f"{lang[:3]}{n}"
            n += 1
        used_codes.add(code)
        vtt_p = os.path.join(outdir, "subs", f"{code}.vtt")
        ass_p = os.path.join(outdir, "subs", f"{code}.ass")
        sub_m3u8 = os.path.join(outdir, "subs", f"{code}.m3u8")
        is_ass_src = sc in ("ass", "ssa")
        try:
            run_cmd(["ffmpeg", "-y", "-i", src, "-map", f"0:{s['index']}", "-c:s", "webvtt", vtt_p], timeout=600)
            if is_ass_src:
                try:
                    run_cmd(["ffmpeg", "-y", "-i", src, "-map", f"0:{s['index']}", "-c:s", "copy", ass_p], timeout=600)
                except Exception:
                    pass
            if os.path.isfile(vtt_p) and os.path.getsize(vtt_p) >= 10:
                has_ass = is_ass_src and os.path.isfile(ass_p) and os.path.getsize(ass_p) >= 10
                sub_dur = max(1, int(round(duration))) if duration > 0 else 3600
                with open(sub_m3u8, "w", encoding="utf-8") as mf:
                    mf.write(
                        "#EXTM3U\n#EXT-X-VERSION:3\n"
                        f"#EXT-X-TARGETDURATION:{sub_dur}\n"
                        "#EXT-X-MEDIA-SEQUENCE:0\n#EXT-X-PLAYLIST-TYPE:VOD\n"
                        f"#EXTINF:{sub_dur:.3f},\n{code}.vtt\n#EXT-X-ENDLIST\n"
                    )
                sub_tracks.append({
                    "code": code,
                    "language": lang,
                    "label": str(lbl)[:60],
                    "source": "embedded",
                    "format": "ass" if has_ass else "vtt",
                    "hasAss": has_ass,
                })
            else:
                sub_tracks.append({"language": lang, "label": str(lbl)[:60], "source": "failed"})
        except Exception:
            sub_tracks.append({"language": lang, "label": str(lbl)[:60], "source": "failed"})

    # Build master.m3u8
    def_aud = find_default_hindi_index(audio_tracks)
    lines = ["#EXTM3U", "#EXT-X-VERSION:6"]
    for i, a in enumerate(audio_tracks):
        is_def = "YES" if i == def_aud else "NO"
        lines.append(
            f'#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID="aud",NAME="{a["label"]}",'
            f'LANGUAGE="{a["language"]}",DEFAULT={is_def},AUTOSELECT=YES,'
            f'URI="audio{i}.m3u8"'
        )
    prod_subs = [s for s in sub_tracks if s.get("code")]
    for s in prod_subs:
        lines.append(
            f'#EXT-X-MEDIA:TYPE=SUBTITLES,GROUP-ID="subs",NAME="{s["label"]}",'
            f'LANGUAGE="{s["language"]}",DEFAULT=NO,AUTOSELECT=NO,'
            f'URI="subs/{s["code"]}.m3u8"'
        )
    raw_br = int(fmt.get("bit_rate") or 0)
    bw = max(raw_br, 2500000 if is_1080p else 1500000)
    sub_attr = ',SUBTITLES="subs"' if prod_subs else ""
    lines.append(f'#EXT-X-STREAM-INF:BANDWIDTH={bw},RESOLUTION={width}x{height},CODECS="{video_codecs}",AUDIO="aud"{sub_attr}')
    lines.append("video.m3u8")
    with open(os.path.join(outdir, "master.m3u8"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")

    return {
        "duration": int(duration),
        "resolution": f"{width}x{height}",
        "audio": audio_tracks,
        "subs": sub_tracks,
        "videoFormat": {
            "codec": "h264" if need_transcode else vcodec,
            "isHevc": bool(is_hevc and not need_transcode),
            "is10Bit": bool(is_10bit and not need_transcode),
            "sourceCodec": vcodec,
            "sourceIs10Bit": bool(is_10bit),
        },
    }


def drive_api_request(method: str, url: str, get_token_fn, **kwargs):
    token = get_token_fn()
    for attempt in range(8):
        headers = kwargs.pop("headers", {})
        headers["Authorization"] = f"Bearer {token}"
        try:
            r = requests.request(method, url, headers=headers, timeout=kwargs.pop("timeout", 60), **kwargs)
            if r.status_code == 401:
                token = get_token_fn(force=True)
                continue
            if r.status_code in (429, 500, 502, 503, 504):
                time.sleep(min(30, 2 * (attempt + 1)))
                continue
            return r
        except Exception as e:
            log(f"Storage request attempt {attempt + 1} error: {e}")
            time.sleep(min(30, 2 * (attempt + 1)))
    raise RuntimeError(f"Storage API request failed after retries: {url}")



def raise_drive_error(resp, context="Drive API"):
    body = ""
    try:
        body = (resp.text or "").replace("\n", " ").strip()[:300]
    except Exception:
        pass
    raise RuntimeError(f"{context} HTTP {resp.status_code}: {body or resp.reason}")

def ensure_drive_folder(name: str, parent_id: str, get_token_fn) -> str:
    q_parts = [f"name='{name}'", "mimeType='application/vnd.google-apps.folder'", "trashed=false"]
    if parent_id:
        q_parts.append(f"'{parent_id}' in parents")
    q = " and ".join(q_parts)
    r = drive_api_request(
        "GET",
        f"https://www.googleapis.com/drive/v3/files?q={urllib.parse.quote(q)}&supportsAllDrives=true&includeItemsFromAllDrives=true&fields=files(id)",
        get_token_fn,
    )
    if r.status_code == 200:
        files = r.json().get("files") or []
        if files:
            return files[0]["id"]
    meta = {"name": name, "mimeType": "application/vnd.google-apps.folder"}
    if parent_id:
        meta["parents"] = [parent_id]
    cr = drive_api_request(
        "POST",
        "https://www.googleapis.com/drive/v3/files?supportsAllDrives=true&fields=id",
        get_token_fn,
        json=meta,
    )
    if not cr.ok:
        raise_drive_error(cr, "Drive folder create")
    return cr.json()["id"]


def upload_file_resumable(local_path: str, name: str, parent_id: str, get_token_fn) -> str:
    total = os.path.getsize(local_path)
    if total == 0:
        meta = {"name": name, "parents": [parent_id]}
        r = drive_api_request(
            "POST",
            "https://www.googleapis.com/drive/v3/files?supportsAllDrives=true&fields=id",
            get_token_fn,
            json=meta,
        )
        if not r.ok:
            raise_drive_error(r, "Drive empty upload")
        fid = r.json()["id"]
    else:
        meta = {"name": name, "parents": [parent_id]}
        init = drive_api_request(
            "POST",
            "https://www.googleapis.com/upload/drive/v3/files?uploadType=resumable&supportsAllDrives=true&fields=id",
            get_token_fn,
            headers={
                "Content-Type": "application/json; charset=UTF-8",
                "X-Upload-Content-Type": "application/octet-stream",
                "X-Upload-Content-Length": str(total),
            },
            data=json.dumps(meta),
        )
        if not init.ok:
            raise_drive_error(init, "Drive resumable init")
        upload_url = init.headers["Location"]
        fid = None
        offset = 0
        with open(local_path, "rb") as f:
            while offset < total:
                f.seek(offset)
                chunk = f.read(CHUNK_SIZE)
                end = offset + len(chunk) - 1
                chunk_ok = False
                for attempt in range(10):
                    try:
                        put_r = requests.put(
                            upload_url,
                            headers={
                                "Content-Length": str(len(chunk)),
                                "Content-Range": f"bytes {offset}-{end}/{total}",
                            },
                            data=chunk,
                            timeout=180,
                        )
                        if put_r.status_code in (200, 201):
                            fid = put_r.json()["id"]
                            offset = total
                            chunk_ok = True
                            break
                        if put_r.status_code == 308:
                            rng = put_r.headers.get("Range")
                            offset = int(rng.split("-")[1]) + 1 if rng and "-" in rng else end + 1
                            chunk_ok = True
                            break
                        if put_r.status_code in (401, 403, 404, 410) and attempt >= 2:
                            # Re-initiate session cleanly if session expired
                            break
                        log(f"Chunk upload HTTP {put_r.status_code} at {offset}/{total}, retrying...")
                    except Exception as ce:
                        log(f"Chunk upload error at {offset}/{total} (attempt {attempt + 1}): {ce}")
                    time.sleep(min(30, 2 * (attempt + 1)))
                if not chunk_ok:
                    raise RuntimeError(f"Upload failed permanently for {name} at byte {offset}/{total}")

    # Set anyone reader permission with retry
    try:
        drive_api_request(
            "POST",
            f"https://www.googleapis.com/drive/v3/files/{fid}/permissions?supportsAllDrives=true",
            get_token_fn,
            json={"role": "reader", "type": "anyone"},
        )
    except Exception as pe:
        log(f"Permission warning on {name}: {pe}")
    return fid


def main():
    cb_url = (os.environ.get("SYNC_CALLBACK_URL") or "").strip()
    secret = (os.environ.get("SYNC_PIPELINE_SECRET") or "").strip()
    job_id = (os.environ.get("JOB_ID") or "").strip()
    job_token = (os.environ.get("JOB_TOKEN") or "").strip()
    client_id = (os.environ.get("SYNC_OAUTH_CLIENT_ID") or "").strip()
    client_secret = (os.environ.get("SYNC_OAUTH_CLIENT_SECRET") or "").strip()

    if not cb_url or not secret or not job_id:
        raise RuntimeError("Missing required runner configuration")

    job_res = post_callback(cb_url, secret, {"action": "fetch_job", "videoId": job_id, "jobToken": job_token})
    if not job_res or not job_res.get("success") or not job_res.get("job"):
        raise RuntimeError(f"Failed to fetch job payload for {job_id}")
    job = job_res["job"]

    work_dir = os.path.join(WORK_ROOT, job_id)
    outdir = os.path.join(work_dir, "stream")
    os.makedirs(outdir, exist_ok=True)

    try:
        post_callback(cb_url, secret, {"action": "progress", "videoId": job_id, "status": "downloading", "processedBy": "github_processor"})
        src = download_source(job, work_dir, client_id, client_secret)
        src_size = os.path.getsize(src)

        post_callback(cb_url, secret, {"action": "progress", "videoId": job_id, "status": "processing", "processedBy": "github_processor"})
        probe = probe_media(src)
        duration = float((probe.get("format") or {}).get("duration") or 0)

        thumb_url, img_folder_id = generate_posters_and_shots(job, src, duration, work_dir)
        built = build_hls_stream(src, probe, outdir)

        # Free input disk space before cloud upload
        try:
            os.remove(src)
        except Exception:
            pass

        post_callback(cb_url, secret, {"action": "progress", "videoId": job_id, "status": "uploading", "processedBy": "github_processor"})
        refresh_token = job["drive_refresh_token"]
        token_cache = {"val": None}

        def get_tok(force=False):
            if force or not token_cache["val"]:
                token_cache["val"] = get_drive_token(client_id, client_secret, refresh_token)
            return token_cache["val"]

        root_folder = (job.get("drive_folder_id") or "").strip()
        v_folder = ensure_drive_folder(job_id, root_folder, get_tok)
        subs_folder = None
        drive_id = int(job["drive_account_id"])
        copies = []

        for root, _, files in os.walk(outdir):
            for fn in sorted(files):
                full = os.path.join(root, fn)
                rel = os.path.relpath(full, outdir).replace("\\", "/")
                parent = v_folder
                if "/" in rel:
                    if not subs_folder:
                        subs_folder = ensure_drive_folder("subs", v_folder, get_tok)
                    parent = subs_folder
                log(f"Uploading {rel} ({os.path.getsize(full) / (1024 * 1024):.1f} MB)...")
                fid = upload_file_resumable(full, fn, parent, get_tok)
                copies.append({
                    "driveAccountId": drive_id,
                    "gdriveFileId": fid,
                    "fileSize": os.path.getsize(full),
                    "note": rel,
                })

        post_callback(cb_url, secret, {
            "action": "complete",
            "videoId": job_id,
            "processedBy": "github_processor",
            "processorWorkerId": job.get("processor_worker_id"),
            "driveAccountId": job.get("drive_account_id"),
            "durationSeconds": built["duration"],
            "resolution": built["resolution"],
            "fileSize": src_size,
            "thumbnailUrl": thumb_url,
            "imageFolderId": img_folder_id,
            "copies": copies,
            "tracks": {"audio": built["audio"], "subs": built["subs"]},
            "videoFormat": built["videoFormat"],
        })
        log(f"Job {job_id} completed successfully.")
    except Exception as e:
        log(f"Job {job_id} failed: {e}")
        post_callback(cb_url, secret, {
            "action": "fail",
            "videoId": job_id,
            "processorWorkerId": job.get("processor_worker_id"),
            "driveAccountId": job.get("drive_account_id"),
            "errorMessage": str(e)[:1500],
        })
        raise
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
