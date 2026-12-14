#!/usr/bin/env python
"""
Animated Walkthrough Video Generator for CyberAware Framework.
Records real animated browser interactions (typing credentials, cursor movement,
button clicks, smooth scrolling, quiz submission) via Playwright + Chrome,
adds synchronized Windows SAPI voiceover + 1080p title/caption overlays,
and encodes CyberAware_Project_Demo.mp4 using FFmpeg.
"""
import os
import sys
import time
import wave
import subprocess
import tempfile
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

import django
os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'config.settings')
django.setup()

import requests
import win32com.client
import imageio_ffmpeg
from PIL import Image, ImageDraw, ImageFont
from playwright.sync_api import sync_playwright

from incidents.models import SecurityIncident
from awareness.models import AwarenessAssignment


CURSOR_INIT_SCRIPT = """
(() => {
  window.addEventListener('DOMContentLoaded', () => {
    const cursor = document.createElement('div');
    cursor.id = 'demo-cursor';
    cursor.style.cssText = `
      position: fixed;
      width: 18px;
      height: 18px;
      border-radius: 50%;
      background: rgba(59, 130, 246, 0.85);
      border: 2px solid #ffffff;
      box-shadow: 0 0 10px rgba(59, 130, 246, 0.9);
      pointer-events: none;
      z-index: 999999;
      transform: translate(-50%, -50%);
      transition: transform 0.08s ease, background 0.15s ease;
      left: 100px;
      top: 100px;
    `;
    document.body.appendChild(cursor);

    document.addEventListener('mousemove', (e) => {
      cursor.style.left = e.clientX + 'px';
      cursor.style.top = e.clientY + 'px';
    });

    document.addEventListener('mousedown', (e) => {
      cursor.style.transform = 'translate(-50%, -50%) scale(1.4)';
      cursor.style.background = 'rgba(249, 115, 22, 0.95)';
      const ripple = document.createElement('div');
      ripple.style.cssText = `
        position: fixed;
        left: ${e.clientX}px;
        top: ${e.clientY}px;
        width: 12px;
        height: 12px;
        border-radius: 50%;
        border: 3px solid #38bdf8;
        pointer-events: none;
        z-index: 999998;
        transform: translate(-50%, -50%) scale(1);
        opacity: 1;
        transition: transform 0.45s ease-out, opacity 0.45s ease-out;
      `;
      document.body.appendChild(ripple);
      requestAnimationFrame(() => {
        ripple.style.transform = 'translate(-50%, -50%) scale(3.5)';
        ripple.style.opacity = '0';
      });
      setTimeout(() => ripple.remove(), 500);
    });

    document.addEventListener('mouseup', () => {
      cursor.style.transform = 'translate(-50%, -50%) scale(1)';
      cursor.style.background = 'rgba(59, 130, 246, 0.85)';
    });
  });
})();
"""


SCENES = [
    {
        "id": "01_login",
        "title": "Step 1: Authentication & Role-Based Access Control",
        "narration": (
            "Welcome to CyberAware, an end-to-end Risk-Based Cybersecurity Awareness Framework. "
            "Let us walk through the complete data flow, starting from endpoint telemetry all the way to user remediation. "
            "First, we sign in as a Security Administrator. Our backend enforces strict role-based access control across "
            "Super Admins, Security Admins, Analysts, and regular employees."
        ),
    },
    {
        "id": "02_admin_dashboard",
        "title": "Step 2: SOC Executive Dashboard & User Risk Watchlist",
        "narration": (
            "Once authenticated, the SOC Executive Dashboard queries PostgreSQL in real time to show active users, "
            "monitored endpoints, processed events, open incidents, and training completion rates, along with Chart.js distributions. "
            "Scrolling down, the User Risk Watchlist ranks every employee by their latest risk score, "
            "allowing admins to spot high-risk users immediately or click Assign Training to intervene before an incident escalates."
        ),
    },
    {
        "id": "03_endpoints_and_telemetry",
        "title": "Step 3: Stage 1 & 2 — Telemetry Collection, Normalization & Separation",
        "narration": (
            "Where does this data come from? Under Monitored Endpoints, we see our live Lenovo Windows laptop streaming Sysmon telemetry in Mode A, "
            "while Mode B supports enterprise Wazuh SIEM integration. "
            "Moving to Security Events, every incoming log is normalized into a unified schema and deduplicated. "
            "Notice how Live Sysmon events and Research Simulation events are strictly tagged and filterable so test data never pollutes live monitoring."
        ),
    },
    {
        "id": "04_correlation_and_incidents",
        "title": "Step 4: Stage 3 — Multi-Event Correlation & Incident Timeline",
        "narration": (
            "Individual alerts do not tell the whole story. Under Correlation Rules, seven sliding-window rules, Rules A through G, "
            "connect related events into a single Security Incident. "
            "Opening Alice's correlated incident shows the complete attack chain in chronological order: five failed logins, a successful login, "
            "a flagged URL visit, a file download, and suspicious process execution, alongside analyst investigation controls."
        ),
    },
    {
        "id": "05_risk_and_ml",
        "title": "Step 5: Stage 4 & 5 — Hybrid Risk Engine & Isolation Forest ML",
        "narration": (
            "Next, how is the risk score calculated? On the Risk Engine Dashboard, discrete rule weights are combined with "
            "Machine Learning using our hybrid formula: 65 percent Rule Score plus 35 percent ML Anomaly Score. "
            "On the ML Pipeline page, our Scikit-learn Isolation Forest model version 1.0.0 extracts 12 behavioral features "
            "and reports its precision, recall, F1-score, and confusion matrix, falling back to Rule-Only mode if no model is active."
        ),
    },
    {
        "id": "06_proactive_and_tracker",
        "title": "Step 6: Stage 6 — Proactive Training & Enterprise Completion Tracker",
        "narration": (
            "Whenever a high-risk incident occurs, the Awareness Recommender automatically assigns targeted training to that user. "
            "In addition, administrators can open Send Proactive Training to assign preventive modules to any user or department before they reach high risk. "
            "In the Enterprise Training Tracker, admins can filter by All, Completed, or Pending to audit who finished training and view their quiz scores."
        ),
    },
    {
        "id": "07_employee_training_and_quiz",
        "title": "Step 7: Stage 7 — Employee Awareness Center & Server-Graded Quiz",
        "narration": (
            "Now let us switch to the employee perspective by signing in as Alice. "
            "She only sees her own personal Awareness Center, with the exact reason each module was assigned. "
            "Opening the module displays learning objectives and defense steps. When she takes the quiz, "
            "correct answers are never sent to the browser; grading happens strictly on the server, automatically marking her assignment Completed upon passing."
        ),
    },
    {
        "id": "08_research_analytics",
        "title": "Step 8: Closed-Loop Research Evaluation & Benchmarking",
        "narration": (
            "Finally, signing back in as Admin, the Research Analytics Dashboard closes the loop. "
            "It benchmarks Rule-Only, ML-Only, and our Hybrid model, showing an improved Hybrid F1-score of 0.906 alongside quiz pass rates "
            "and CSV exports for reproducible research. This completes the end-to-end CyberAware workflow. Thank you for watching."
        ),
    },
]


def synthesize_tts(text: str, out_wav: Path) -> float:
    """Generates a WAV audio file using Windows SAPI5 TTS and returns duration in seconds."""
    speaker = win32com.client.Dispatch("SAPI.SpVoice")
    speaker.Rate = 1
    stream = win32com.client.Dispatch("SAPI.SpFileStream")
    stream.Open(str(out_wav), 3, False)
    speaker.AudioOutputStream = stream
    speaker.Speak(text)
    stream.Close()

    with wave.open(str(out_wav), 'rb') as wf:
        return wf.getnframes() / float(wf.getframerate())


def create_overlay_png(title: str, caption: str, out_overlay_path: Path) -> None:
    """Creates a 1920x1080 RGBA overlay with top title bar, transparent viewport window, and bottom caption bar."""
    overlay = Image.new("RGBA", (1920, 1080), (11, 17, 32, 255))
    draw = ImageDraw.Draw(overlay)

    # Clear transparent rectangle where the 1520x864 browser video will sit (x=200..1720, y=66..930)
    x_off, y_off, vid_w, vid_h = 200, 66, 1520, 864
    draw.rectangle([(x_off, y_off), (x_off + vid_w - 1, y_off + vid_h - 1)], fill=(0, 0, 0, 0))
    draw.rectangle([(x_off - 2, y_off - 2), (x_off + vid_w + 1, y_off + vid_h + 1)], outline=(51, 65, 85, 255), width=2)

    try:
        title_font = ImageFont.truetype("C:/Windows/Fonts/segoeuib.ttf", 30)
        cap_font = ImageFont.truetype("C:/Windows/Fonts/segoeui.ttf", 22)
    except Exception:
        title_font = ImageFont.load_default()
        cap_font = ImageFont.load_default()

    # Top bar
    draw.rectangle([(0, 0), (1920, 58)], fill=(15, 23, 42, 255))
    draw.line([(0, 58), (1920, 58)], fill=(59, 130, 246, 255), width=2)
    draw.text((36, 12), title, font=title_font, fill=(248, 250, 252, 255))

    # Bottom caption bar
    draw.rectangle([(0, 940), (1920, 1080)], fill=(15, 23, 42, 255))
    draw.line([(0, 940), (1920, 940)], fill=(51, 65, 85, 255), width=2)

    words = caption.split()
    lines = []
    current = ""
    for w in words:
        test = f"{current} {w}".strip()
        if len(test) <= 138:
            current = test
        else:
            lines.append(current)
            current = w
    if current:
        lines.append(current)

    y_text = 952
    for line in lines[:4]:
        draw.text((40, y_text), line, font=cap_font, fill=(226, 232, 240, 255))
        y_text += 29

    overlay.save(out_overlay_path)


def smooth_move_and_click(page, selector: str, wait_after_ms: int = 500):
    loc = page.locator(selector).first
    loc.scroll_into_view_if_needed()
    box = loc.bounding_box()
    if box:
        cx = box["x"] + box["width"] / 2
        cy = box["y"] + box["height"] / 2
        page.mouse.move(cx, cy, steps=20)
        page.wait_for_timeout(150)
        page.mouse.click(cx, cy)
    else:
        loc.click()
    page.wait_for_timeout(wait_after_ms)


def smooth_move_and_type(page, selector: str, text: str, delay: int = 75):
    loc = page.locator(selector).first
    box = loc.bounding_box()
    if box:
        page.mouse.move(box["x"] + box["width"] / 2, box["y"] + box["height"] / 2, steps=18)
        page.mouse.click(box["x"] + box["width"] / 2, box["y"] + box["height"] / 2)
    else:
        loc.click()
    page.wait_for_timeout(150)
    loc.type(text, delay=delay)
    page.wait_for_timeout(250)


def smooth_scroll(page, delta_y: int, steps: int = 20, step_wait: int = 55):
    dy = delta_y / steps
    for _ in range(steps):
        page.evaluate(f"window.scrollBy(0, {dy})")
        page.wait_for_timeout(step_wait)


def record_scene(browser, base_url: str, tmp: Path, scene_id: str, action_fn, storage_state=None, save_state_to=None):
    rec_dir = tmp / f"rec_{scene_id}"
    rec_dir.mkdir(parents=True, exist_ok=True)
    ctx_kwargs = {
        "viewport": {"width": 1440, "height": 860},
        "record_video_dir": str(rec_dir),
        "record_video_size": {"width": 1440, "height": 860},
    }
    if storage_state:
        ctx_kwargs["storage_state"] = str(storage_state)

    context = browser.new_context(**ctx_kwargs)
    context.add_init_script(CURSOR_INIT_SCRIPT)
    page = context.new_page()

    action_fn(page, base_url)

    if save_state_to:
        context.storage_state(path=str(save_state_to))

    video_path = page.video.path()
    context.close()
    return Path(video_path)


def record_all_scenes(base_url: str, tmp: Path) -> dict[str, Path]:
    # Pre-fetch IDs before Playwright starts
    inc = SecurityIncident.objects.filter(user__username='alice').order_by('-last_seen').first() or SecurityIncident.objects.first()
    inc_id = str(inc.pk) if inc else None

    assign = AwarenessAssignment.objects.filter(user__username="alice", status="ASSIGNED").first() or AwarenessAssignment.objects.filter(user__username="alice").first()
    content_id = str(assign.content.pk) if assign else None
    quiz = assign.content.quizzes.filter(is_active=True).first() if assign else None
    quiz_id = str(quiz.pk) if quiz else None
    correct_opt_ids = []
    if quiz:
        for q in quiz.questions.all():
            opt = q.options.filter(is_correct=True).first() or q.options.first()
            if opt:
                correct_opt_ids.append(str(opt.id))

    admin_state = tmp / "admin_state.json"
    alice_state = tmp / "alice_state.json"
    recorded = {}

    with sync_playwright() as p:
        browser = p.chromium.launch(channel="chrome", headless=True)

        # Scene 1: Animated Login
        def s1(page, url):
            page.goto(f"{url}/accounts/login/", wait_until="networkidle")
            page.wait_for_timeout(1000)
            smooth_move_and_type(page, 'input[name="username"]', "admin", delay=95)
            smooth_move_and_type(page, 'input[name="password"]', "AdminPassword123!", delay=75)
            smooth_move_and_click(page, 'button[type="submit"]', wait_after_ms=1500)
            page.wait_for_load_state("networkidle")
            page.wait_for_timeout(1200)

        recorded["01_login"] = record_scene(browser, base_url, tmp, "01_login", s1, save_state_to=admin_state)
        print("  [Recorded] 01_login.webm")

        # Scene 2: Admin Dashboard + Scroll to Watchlist
        def s2(page, url):
            page.goto(f"{url}/analytics/admin-dashboard/", wait_until="networkidle")
            page.wait_for_timeout(2200)
            smooth_scroll(page, 640, steps=28, step_wait=70)
            page.wait_for_timeout(2000)
            smooth_scroll(page, 300, steps=15, step_wait=60)
            page.wait_for_timeout(1500)

        recorded["02_admin_dashboard"] = record_scene(browser, base_url, tmp, "02_admin_dashboard", s2, storage_state=admin_state)
        print("  [Recorded] 02_admin_dashboard.webm")

        # Scene 3: Endpoints & Security Events (Live vs Simulation)
        def s3(page, url):
            page.goto(f"{url}/endpoints/", wait_until="networkidle")
            page.wait_for_timeout(2500)
            smooth_move_and_click(page, 'a[href="/telemetry/"]', wait_after_ms=1200)
            page.wait_for_load_state("networkidle")
            page.wait_for_timeout(1800)
            page.select_option('select[name="mode"]', 'live')
            smooth_move_and_click(page, 'button[type="submit"]', wait_after_ms=1500)
            page.wait_for_load_state("networkidle")
            page.wait_for_timeout(1500)

        recorded["03_endpoints_and_telemetry"] = record_scene(browser, base_url, tmp, "03_endpoints_and_telemetry", s3, storage_state=admin_state)
        print("  [Recorded] 03_endpoints_and_telemetry.webm")

        # Scene 4: Correlation Rules -> Incidents -> Incident Detail
        def s4(page, url):
            page.goto(f"{url}/correlation/rules/", wait_until="networkidle")
            page.wait_for_timeout(2400)
            smooth_move_and_click(page, 'a[href="/incidents/"]', wait_after_ms=1200)
            page.wait_for_load_state("networkidle")
            page.wait_for_timeout(1500)
            if inc_id:
                smooth_move_and_click(page, f'a[href="/incidents/{inc_id}/"]', wait_after_ms=1200)
                page.wait_for_load_state("networkidle")
                page.wait_for_timeout(1800)
                smooth_scroll(page, 560, steps=24, step_wait=65)
                page.wait_for_timeout(1800)

        recorded["04_correlation_and_incidents"] = record_scene(browser, base_url, tmp, "04_correlation_and_incidents", s4, storage_state=admin_state)
        print("  [Recorded] 04_correlation_and_incidents.webm")

        # Scene 5: Risk Engine -> ML Anomaly Pipeline
        def s5(page, url):
            page.goto(f"{url}/risk/", wait_until="networkidle")
            page.wait_for_timeout(2400)
            smooth_scroll(page, 350, steps=16, step_wait=55)
            page.wait_for_timeout(1500)
            smooth_move_and_click(page, 'a[href="/ml/"]', wait_after_ms=1200)
            page.wait_for_load_state("networkidle")
            page.wait_for_timeout(2200)
            smooth_scroll(page, 380, steps=18, step_wait=55)
            page.wait_for_timeout(1500)

        recorded["05_risk_and_ml"] = record_scene(browser, base_url, tmp, "05_risk_and_ml", s5, storage_state=admin_state)
        print("  [Recorded] 05_risk_and_ml.webm")

        # Scene 6: Proactive Assignment -> Enterprise Completion Tracker
        def s6(page, url):
            page.goto(f"{url}/awareness/assign/", wait_until="networkidle")
            page.wait_for_timeout(2500)
            smooth_move_and_click(page, 'a[href*="view=all"]', wait_after_ms=1200)
            page.wait_for_load_state("networkidle")
            page.wait_for_timeout(2000)
            smooth_move_and_click(page, 'a[href*="status=COMPLETED"]', wait_after_ms=1500)
            page.wait_for_load_state("networkidle")
            page.wait_for_timeout(1500)

        recorded["06_proactive_and_tracker"] = record_scene(browser, base_url, tmp, "06_proactive_and_tracker", s6, storage_state=admin_state)
        print("  [Recorded] 06_proactive_and_tracker.webm")

        # Scene 7: Employee (Alice) Login -> Awareness -> Module -> Quiz -> Result
        def s7(page, url):
            page.goto(f"{url}/accounts/login/", wait_until="networkidle")
            page.wait_for_timeout(600)
            smooth_move_and_type(page, 'input[name="username"]', "alice", delay=85)
            smooth_move_and_type(page, 'input[name="password"]', "UserPassword123!", delay=70)
            smooth_move_and_click(page, 'button[type="submit"]', wait_after_ms=1200)
            page.wait_for_load_state("networkidle")
            page.wait_for_timeout(1800)

            if content_id:
                smooth_move_and_click(page, f'a[href="/awareness/content/{content_id}/"]', wait_after_ms=1200)
                page.wait_for_load_state("networkidle")
                page.wait_for_timeout(1600)
                smooth_scroll(page, 420, steps=18, step_wait=50)
                page.wait_for_timeout(1000)

                if quiz_id:
                    smooth_move_and_click(page, f'a[href="/training/quiz/{quiz_id}/take/"]', wait_after_ms=1200)
                    page.wait_for_load_state("networkidle")
                    page.wait_for_timeout(1000)
                    for opt_id in correct_opt_ids:
                        smooth_move_and_click(page, f'#opt_{opt_id}', wait_after_ms=450)
                    smooth_scroll(page, 400, steps=12, step_wait=40)
                    smooth_move_and_click(page, 'button[type="submit"]', wait_after_ms=1500)
                    page.wait_for_load_state("networkidle")
                    page.wait_for_timeout(2200)

        recorded["07_employee_training_and_quiz"] = record_scene(browser, base_url, tmp, "07_employee_training_and_quiz", s7, save_state_to=alice_state)
        print("  [Recorded] 07_employee_training_and_quiz.webm")

        # Scene 8: Research Analytics
        def s8(page, url):
            page.goto(f"{url}/analytics/research/", wait_until="networkidle")
            page.wait_for_timeout(2500)
            smooth_scroll(page, 420, steps=20, step_wait=65)
            page.wait_for_timeout(2500)

        recorded["08_research_analytics"] = record_scene(browser, base_url, tmp, "08_research_analytics", s8, storage_state=admin_state)
        print("  [Recorded] 08_research_analytics.webm")

        browser.close()

    return recorded


def get_media_duration(ffmpeg_exe: str, media_path: Path) -> float:
    """Gets duration of a media file using ffmpeg stderr output."""
    res = subprocess.run([ffmpeg_exe, "-i", str(media_path)], capture_output=True, text=True)
    for line in res.stderr.splitlines():
        if "Duration:" in line:
            t_str = line.split("Duration:")[1].split(",")[0].strip()
            h, m, s = t_str.split(":")
            return int(h) * 3600 + int(m) * 60 + float(s)
    return 5.0


def main():
    port = 8766
    base_url = f"http://127.0.0.1:{port}"
    out_video = BASE_DIR / "CyberAware_Project_Demo.mp4"
    ffmpeg_exe = imageio_ffmpeg.get_ffmpeg_exe()

    print("[*] Starting temporary Django server for animated recording...")
    server_proc = subprocess.Popen(
        [sys.executable, "manage.py", "runserver", f"127.0.0.1:{port}", "--noreload"],
        cwd=str(BASE_DIR),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL
    )

    try:
        for _ in range(30):
            try:
                if requests.get(f"{base_url}/accounts/login/", timeout=2).status_code == 200:
                    break
            except Exception:
                time.sleep(0.5)
        else:
            raise RuntimeError("Django server failed to start in time.")

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            overlays_dir = tmp / "overlays"
            audio_dir = tmp / "audio"
            segs_dir = tmp / "segments"
            for d in (overlays_dir, audio_dir, segs_dir):
                d.mkdir(parents=True, exist_ok=True)

            print("[*] Recording animated browser interactions via Chrome...")
            recorded_videos = record_all_scenes(base_url, tmp)

            concat_list = []
            print("[*] Synthesizing narration & compositing 1080p animated scenes...")
            for scene in SCENES:
                sid = scene["id"]
                webm_path = recorded_videos.get(sid)
                if not webm_path or not webm_path.exists():
                    continue

                wav_path = audio_dir / f"{sid}.wav"
                overlay_path = overlays_dir / f"{sid}.png"
                seg_path = segs_dir / f"{sid}.mp4"

                audio_dur = synthesize_tts(scene["narration"], wav_path)
                vid_dur = get_media_duration(ffmpeg_exe, webm_path)
                target_dur = audio_dur + 0.7

                create_overlay_png(scene["title"], scene["narration"], overlay_path)

                # Stretch or pad video smoothly so the entire animation fits inside target_dur
                speed_factor = target_dur / max(vid_dur, 0.5)
                speed_factor = max(0.75, min(speed_factor, 2.2))

                vf = (
                    f"[0:v]setpts={speed_factor:.4f}*PTS,scale=1520:864:flags=lanczos,"
                    f"tpad=stop_mode=clone:stop_duration=15[vid];"
                    f"[1:v][vid]overlay=200:66:shortest=0[comp];"
                    f"[comp][1:v]overlay=0:0[outv]"
                )
                # Simpler clean filter: pad canvas to 1920x1080 at (200,66), then overlay RGBA frame
                vf_clean = (
                    f"[0:v]setpts={speed_factor:.4f}*PTS,scale=1520:864:flags=lanczos,"
                    f"pad=1920:1080:200:66:color=0x0b1120,"
                    f"tpad=stop_mode=clone:stop_duration=20[bg];"
                    f"[bg][1:v]overlay=0:0[outv]"
                )

                cmd = [
                    ffmpeg_exe, "-y",
                    "-i", str(webm_path),
                    "-i", str(overlay_path),
                    "-i", str(wav_path),
                    "-filter_complex", vf_clean,
                    "-map", "[outv]",
                    "-map", "2:a",
                    "-c:v", "libx264", "-preset", "fast", "-crf", "20",
                    "-c:a", "aac", "-b:a", "192k",
                    "-pix_fmt", "yuv420p",
                    "-t", f"{target_dur:.2f}",
                    str(seg_path)
                ]
                subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                concat_list.append(seg_path)
                print(f"  [Encoded] {sid}.mp4 (audio={audio_dur:.1f}s, video={vid_dur:.1f}s -> {target_dur:.1f}s)")

            concat_file = tmp / "concat.txt"
            concat_file.write_text(
                "\n".join([f"file '{str(p).replace(chr(92), '/')}'" for p in concat_list]),
                encoding="utf-8"
            )
            print(f"[*] Merging {len(concat_list)} animated scenes into {out_video}...")
            subprocess.run([
                ffmpeg_exe, "-y",
                "-f", "concat", "-safe", "0",
                "-i", str(concat_file),
                "-c", "copy",
                str(out_video)
            ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

            print(f"[+] Animated demo video created successfully: {out_video}")
    finally:
        server_proc.terminate()
        server_proc.wait(timeout=5)


if __name__ == "__main__":
    main()
