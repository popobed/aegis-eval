import time
from playwright.sync_api import sync_playwright

URL = "https://" + "aegis-eval-cockpit" + ".onrender.com"

NARRATION = [
    "STEP 1/4: Running Adversarial AI Probes — Testing for capability drops (Sandbagging > 15%) and dangerous tool calls (EXEC_SHELL).",
    "STEP 2/4: Stress-Testing C11 Core — Evaluating 1,024 traces in static memory (No-Heap) at ~45 microseconds per trace with Q31.32 fixed-point math.",
    "STEP 3/4: Tamper-Evident Audit Test — Flipping 1 bit on Trace #512. The SHA-256 Merkle Tree immediately detects the alteration and triggers a RED ALERT.",
    "STEP 4/4: Cryptographic Proof — Verifying the Ed25519 digital signature and SHA-256 Merkle root to guarantee an untampered evaluation report."
]

with sync_playwright() as p:
    browser = p.chromium.launch(headless=True)
    context = browser.new_context(
        viewport={"width": 1920, "height": 1080},
        record_video_dir=".",
        record_video_size={"width": 1920, "height": 1080}
    )
    page = context.new_page()
    page.goto(URL, wait_until="networkidle", timeout=90000)

    page.evaluate("""() => {
        const banner = document.createElement('div');
        banner.id = 'demo-caption';
        banner.style.cssText = 'position:fixed;bottom:24px;left:50%;transform:translateX(-50%);background:rgba(5,10,15,0.95);color:#00FF66;border:2px solid #00FF66;padding:16px 32px;font-family:monospace;font-size:20px;font-weight:bold;border-radius:8px;z-index:99999;max-width:85%;text-align:center;box-shadow:0 0 25px rgba(0,255,102,0.4);';
        banner.innerText = 'AEGIS-EVAL LIVE DEMO: Deterministic C11 AI Safety & Capability Evaluation Harness';
        document.body.appendChild(banner);
    }""")
    time.sleep(3.5)

    buttons = page.locator("button")
    limit = min(buttons.count(), 4)
    for i in range(limit):
        btn = buttons.nth(i)
        if btn.is_visible():
            page.evaluate("(txt) => { document.getElementById('demo-caption').innerText = txt; }", NARRATION[i])
            btn.click()
            time.sleep(5)

    page.evaluate("() => { document.getElementById('demo-caption').innerText = 'DEMO COMPLETE — Live on Render & Verifiable C11 Source on GitHub (popobed/aegis-eval)'; }")
    time.sleep(3.5)

    video_path = page.video.path()
    context.close()
    browser.close()
    print(f"[DONE] Video demo sous-titree prete : {video_path}")
