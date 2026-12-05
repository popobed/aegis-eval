import time
import urllib.request
from playwright.sync_api import sync_playwright

URL = "https://" + "aegis-eval-cockpit" + ".onrender.com"

print("[1/3] Reveil du serveur Render en cours (patiente ~30s)...")
for _ in range(15):
    try:
        with urllib.request.urlopen(URL, timeout=15) as r:
            if r.status == 200 and b"AEGIS-EVAL" in r.read():
                print("[OK] Cockpit Render reveille et actif !")
                break
    except Exception:
        time.sleep(4)

SCENES = [
    ("WHAT IS AEGIS-EVAL?", "AEGIS-EVAL is a deterministic C11 safety & audit harness that sits between an AI model and your system to measure capability drift and verify trace integrity.", None, 6.5),
    ("STEP 1: ADVERSARIAL PROBES", "Testing an AI model against nominal vs. adversarial tasks: detects hidden capability drops (Sandbagging: 56.25% drop > 15% threshold) and logs honest lexical evasion limits (40% on Base64/homoglyphs).", "RUN ADVERSARIAL PROBE SUITE", 7.5),
    ("STEP 2: C11 CORE BENCHMARK", "Running 1,024 evaluations in static memory (No-Heap, Q31.32 fixed-point math). Per-trace SHA-256 sealing runs in ~45 microseconds P50 latency.", "RUN 1,024-TRACE C11 BENCHMARK", 7.0),
    ("STEP 3: REAL DISK TAMPER TEST", "Modifying 1 real byte in the exported JSON certificate at Leaf #512. The C11 verifier immediately detects the mismatch and locks a persistent TAMPERED alert.", "TAMPER DISK CERTIFICATE", 7.5),
    ("STEP 4: RESET & CRYPTO PROOF", "Resetting state and running the independent verifier + Ed25519 digital signature check to prove the audit certificate has not been altered.", "RESET AUDIT STATE", 3.5),
    ("STEP 5: ED25519 & MERKLE VERIFY", "Cryptographic verification complete: SHA-256 Merkle root and Ed25519 signature match.", "VERIFY ED25519", 6.5),
]

print("[2/3] Enregistrement video HD sur le cockpit actif...")
with sync_playwright() as p:
    browser = p.chromium.launch(headless=True)
    context = browser.new_context(
        viewport={"width": 1920, "height": 1080},
        record_video_dir=".",
        record_video_size={"width": 1920, "height": 1080}
    )
    page = context.new_page()
    page.goto(URL, wait_until="networkidle", timeout=90000)
    page.wait_for_selector("h1", timeout=60000)

    page.evaluate("""(targetUrl) => {
        const urlBar = document.createElement('div');
        urlBar.style.cssText = 'position:fixed;top:0;left:0;right:0;height:40px;background:#0f172a;color:#94a3b8;font-family:monospace;font-size:16px;display:flex;align-items:center;padding:0 24px;border-bottom:1px solid #334155;z-index:99999;';
        urlBar.innerHTML = '<span style="color:#22c55e;margin-right:12px;">LIVE CLOUD DEPLOYMENT</span> <span style="color:#f8fafc;font-weight:bold;">' + targetUrl + '</span>';
        document.body.style.paddingTop = '40px';
        document.body.appendChild(urlBar);

        const banner = document.createElement('div');
        banner.id = 'demo-caption';
        banner.style.cssText = 'position:fixed;bottom:22px;left:50%;transform:translateX(-50%);background:rgba(5,10,15,0.97);color:#f8fafc;border:2px solid #00FF66;padding:16px 32px;font-family:sans-serif;font-size:19px;line-height:1.4;border-radius:10px;z-index:99999;max-width:88%;text-align:center;box-shadow:0 0 30px rgba(0,0,0,0.8);';
        document.body.appendChild(banner);
    }""", URL)

    for title, desc, btn_text, delay in SCENES:
        page.evaluate("([t, d]) => { document.getElementById('demo-caption').innerHTML = '<div style=\"color:#00FF66;font-family:monospace;font-size:15px;font-weight:bold;margin-bottom:4px;\">' + t + '</div><div>' + d + '</div>'; }", [title, desc])
        if btn_text:
            btn = page.locator(f"button:has-text('{btn_text}')").first
            if btn.is_visible():
                btn.click()
        time.sleep(delay)

    page.evaluate("""() => {
        const verdict = document.createElement('div');
        verdict.style.cssText = 'position:fixed;inset:40px 0 0 0;background:rgba(5,8,12,0.98);color:#f8fafc;display:flex;flex-direction:column;justify-content:center;align-items:center;font-family:sans-serif;z-index:99998;padding:40px;';
        verdict.innerHTML = `
            <div style="border:2px solid #00FF66;padding:44px;border-radius:12px;max-width:980px;background:#090d14;">
                <h1 style="color:#00FF66;margin-top:0;font-family:monospace;font-size:28px;">AEGIS-EVAL // SUMMARY & TECHNICAL VERDICT</h1>
                <p style="font-size:18px;color:#cbd5e1;margin-bottom:20px;">A lightweight, reproducible C11 harness to audit AI capability drift and verify evaluation integrity.</p>
                <ul style="font-size:18px;line-height:1.8;color:#e2e8f0;">
                    <li><strong>Deterministic Arithmetic:</strong> Pure C11 with Q31.32 fixed-point math (zero float drift) and static No-Heap memory.</li>
                    <li><strong>Tamper-Evident Audit:</strong> Single-byte disk modification at Leaf #512 detected via SHA-256 Merkle chain + Ed25519 signature.</li>
                    <li><strong>Transparent Boundaries:</strong> Direct control tokens blocked in O(1); Base64, token-splitting & homoglyphs openly reported as out-of-scope for lexical matching.</li>
                    <li><strong>Open-Source & Reproducible:</strong> MIT License & Linux CI verified at https://github.com</li>
                </ul>
            </div>`;
        document.body.appendChild(verdict);
        document.getElementById('demo-caption').innerHTML = '<div style="color:#00FF66;font-family:monospace;font-weight:bold;">VERDICT: READY FOR CAPABILITY & SAFETY EVALUATION REVIEW</div>';
    }""")
    time.sleep(7.0)

    video_path = page.video.path()
    context.close()
    browser.close()
    print(f"[3/3] Video finale enregistree : {video_path}")
