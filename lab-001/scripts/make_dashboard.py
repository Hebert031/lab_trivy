#!/usr/bin/env python3
from pathlib import Path
import datetime
import json

REPORTS = [
    ("Trivy FS", "trivy-fs.html", "Repo scan (vuln/misconfig/secrets)"),
    ("Trivy Config", "trivy-config.html", "K8s manifests (misconfig)"),
    ("Trivy Image", "trivy-image.html", "Container image (vuln)"),
    ("Trivy K8s", "trivy-k8s.html", "Cluster summary (dashboard)"),
    ("SBOM", "sbom.html", "CycloneDX SBOM viewer"),
]

EXTRAS = [
    ("FS JSON", "trivy-fs.json"),
    ("Config JSON", "trivy-config.json"),
    ("Image JSON", "trivy-image.json"),
    ("K8s TXT", "trivy-k8s.txt"),
    ("SARIF", "../trivy-results.sarif"),
    ("SBOM JSON", "../sbom.cdx.json"),
]

HTML_TEMPLATE = r"""<!doctype html>
<html lang="pt-br">
<head>
  <meta charset="utf-8"/>
  <meta name="viewport" content="width=device-width,initial-scale=1"/>
  <title>Security Dashboard (Trivy)</title>
  <style>
    :root {
      --bg:#0b1020;
      --panel: rgba(255,255,255,.06);
      --panel2: rgba(255,255,255,.10);
      --border: rgba(255,255,255,.12);
      --text: rgba(255,255,255,.92);
      --muted: rgba(255,255,255,.70);
      --shadow: 0 14px 40px rgba(0,0,0,.35);
      --radius: 16px;
      --blue:#60a5fa;
      --good:#22c55e;
      --bad:#ef4444;
    }
    @media (prefers-color-scheme: light) {
      :root {
        --bg:#f6f7fb;
        --panel: rgba(0,0,0,.05);
        --panel2: rgba(0,0,0,.08);
        --border: rgba(0,0,0,.12);
        --text: rgba(0,0,0,.88);
        --muted: rgba(0,0,0,.60);
        --shadow: 0 14px 40px rgba(0,0,0,.12);
        --blue:#0369a1;
      }
    }
    *{box-sizing:border-box;font-family: ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,Arial;}
    body{
      margin:0;
      color:var(--text);
      background:
        radial-gradient(1200px 600px at 10% 0%, rgba(96,165,250,.22), transparent 55%),
        radial-gradient(1200px 600px at 90% 0%, rgba(167,139,250,.18), transparent 55%),
        var(--bg);
      height:100vh;
      overflow:hidden;
    }
    a{color:var(--blue);text-decoration:none}
    a:hover{text-decoration:underline}

    .layout{display:grid;grid-template-columns:320px 1fr;height:100vh}
    @media (max-width: 980px){.layout{grid-template-columns:1fr}}

    .sidebar{
      border-right:1px solid var(--border);
      background: rgba(10,15,32,.40);
      backdrop-filter: blur(12px);
      overflow:auto;
    }
    @media (prefers-color-scheme: light){.sidebar{background: rgba(255,255,255,.70);}}

    .top{padding:14px 14px 10px;border-bottom:1px solid var(--border)}
    .title{font-weight:900;letter-spacing:-.02em}
    .sub{margin-top:6px;color:var(--muted);font-size:12px;line-height:1.35}
    .pill{display:inline-flex;gap:8px;align-items:center;border:1px solid var(--border);background:var(--panel2);
      padding:4px 10px;border-radius:999px;font-size:12px;color:var(--muted);margin-top:10px}
    .dot{width:8px;height:8px;border-radius:999px;background:var(--good)}

    .nav{padding:10px 10px 16px}
    .item{
      display:flex;flex-direction:column;gap:6px;
      padding:10px 10px;
      border:1px solid transparent;
      border-radius: 14px;
      cursor:pointer;
    }
    .item:hover{background:var(--panel);border-color:var(--border)}
    .item.active{background:var(--panel2);border-color:var(--border)}
    .item .h{display:flex;justify-content:space-between;align-items:center;gap:10px}
    .item .name{font-weight:900}
    .item .desc{color:var(--muted);font-size:12px;line-height:1.35}
    .badge{
      font-size:11px;font-weight:900;
      border:1px solid var(--border);
      background: rgba(255,255,255,.05);
      padding:3px 8px;border-radius:999px;
      color:var(--muted);
      white-space:nowrap;
    }
    .badge.ok{
      border-color: color-mix(in srgb, var(--good) 40%, var(--border));
      background: color-mix(in srgb, var(--good) 16%, transparent);
      color: color-mix(in srgb, var(--good) 80%, var(--text));
    }
    .badge.missing{
      border-color: color-mix(in srgb, var(--bad) 40%, var(--border));
      background: color-mix(in srgb, var(--bad) 16%, transparent);
      color: color-mix(in srgb, var(--bad) 80%, var(--text));
    }

    .extras{padding:10px 10px 16px;border-top:1px solid var(--border)}
    .extras .k{color:var(--muted);font-size:12px;letter-spacing:.06em;text-transform:uppercase;margin:10px 6px}
    .extra-links{display:flex;flex-wrap:wrap;gap:8px;padding:0 6px 12px}
    .chip{display:inline-flex;gap:8px;align-items:center;border:1px solid var(--border);background:var(--panel);
      padding:6px 10px;border-radius:999px;font-size:12px}
    .chip .s{opacity:.8}
    .chip.missing{opacity:.55}

    .main{display:flex;flex-direction:column;height:100vh}
    .main-top{
      display:flex;align-items:center;justify-content:space-between;gap:12px;
      padding:12px 14px;border-bottom:1px solid var(--border);
      background: rgba(10,15,32,.40);backdrop-filter: blur(12px);
    }
    @media (prefers-color-scheme: light){.main-top{background: rgba(255,255,255,.70);}}
    .main-top .left{display:flex;flex-direction:column;gap:4px}
    .main-top .t{font-weight:900;letter-spacing:-.02em}
    .main-top .d{color:var(--muted);font-size:12px}
    .btns{display:flex;gap:8px;flex-wrap:wrap}
    .btn{
      border:1px solid var(--border);
      background: var(--panel);
      color: var(--text);
      padding:8px 10px;border-radius:12px;
      font-size:12px;font-weight:900;
      cursor:pointer;
    }
    .btn:hover{background: var(--panel2)}

    iframe{width:100%;height:100%;border:0;background: transparent;}

    .hint{
      position:fixed;right:14px;bottom:14px;
      font-size:12px;color:var(--muted);
      border:1px solid var(--border);
      background: var(--panel);
      border-radius: 12px;
      padding:8px 10px;
      box-shadow: var(--shadow);
    }
  </style>
</head>
<body>
  <div class="layout">
    <aside class="sidebar">
      <div class="top">
        <div class="title">Security Dashboard</div>
        <div class="sub">Um painel único para navegar pelos relatórios do Trivy + SBOM.<br/>Gerado em __NOW__.</div>
        <div class="pill"><span class="dot"></span><span>reports/index.html</span></div>
      </div>

      <nav class="nav" id="nav"></nav>

      <div class="extras">
        <div class="k">Artefatos</div>
        <div class="extra-links" id="extras"></div>
      </div>
    </aside>

    <main class="main">
      <div class="main-top">
        <div class="left">
          <div class="t" id="curTitle"></div>
          <div class="d" id="curDesc"></div>
        </div>
        <div class="btns">
          <button class="btn" id="openNew">Abrir em nova aba</button>
          <button class="btn" id="reload">Recarregar</button>
        </div>
      </div>
      <iframe id="frame" src=""></iframe>
    </main>
  </div>

  <div class="hint">Dica: use o menu lateral e a busca dentro de cada relatório.</div>

  <script>
    const reports = __REPORTS_JSON__;
    const extras = __EXTRAS_JSON__;

    const nav = document.getElementById('nav');
    const extrasEl = document.getElementById('extras');

    const frame = document.getElementById('frame');
    const curTitle = document.getElementById('curTitle');
    const curDesc = document.getElementById('curDesc');
    const openNew = document.getElementById('openNew');
    const reloadBtn = document.getElementById('reload');

    function setActive(idx) {
      const r = reports[idx];
      if (!r) return;

      document.querySelectorAll('.item').forEach(el => el.classList.remove('active'));
      const el = document.querySelector('.item[data-idx="' + idx + '"]');
      if (el) el.classList.add('active');

      curTitle.textContent = r.title;
      curDesc.textContent = r.desc + (r.exists ? "" : " (arquivo não encontrado)");

      frame.src = r.file;
      location.hash = "#" + encodeURIComponent(r.file);
    }

    function buildNav() {
      nav.innerHTML = "";
      reports.forEach((r, idx) => {
        const badgeClass = r.exists ? "ok" : "missing";
        const badgeTxt = r.exists ? "OK" : "MISSING";
        const div = document.createElement('div');
        div.className = "item";
        div.setAttribute("data-idx", idx);
        div.innerHTML =
          '<div class="h">' +
            '<div class="name">' + r.title + '</div>' +
            '<div class="badge ' + badgeClass + '">' + badgeTxt + '</div>' +
          '</div>' +
          '<div class="desc">' + r.desc + '</div>';
        div.onclick = () => setActive(idx);
        nav.appendChild(div);
      });
    }

    function buildExtras() {
      extrasEl.innerHTML = "";
      extras.forEach((x) => {
        const a = document.createElement('a');
        a.href = x.file;
        a.target = "_blank";
        a.className = "chip " + (x.exists ? "" : "missing");
        a.innerHTML = '<span class="s">📄</span> ' + x.title;
        extrasEl.appendChild(a);
      });
    }

    openNew.onclick = () => {
      const src = frame.getAttribute("src");
      if (src) window.open(src, "_blank");
    };
    reloadBtn.onclick = () => frame.contentWindow ? frame.contentWindow.location.reload() : (frame.src = frame.src);

    buildNav();
    buildExtras();

    const hash = decodeURIComponent(location.hash.replace(/^#/, ""));
    const idxFromHash = reports.findIndex(r => r.file === hash);
    if (idxFromHash >= 0) {
      setActive(idxFromHash);
    } else {
      const idx = reports.findIndex(r => r.exists);
      setActive(idx >= 0 ? idx : 0);
    }
  </script>
</body>
</html>
"""

def main():
    reports_dir = Path("reports")
    reports_dir.mkdir(parents=True, exist_ok=True)

    now = datetime.datetime.now().isoformat(timespec="seconds")

    items = []
    for title, file, desc in REPORTS:
        p = reports_dir / file
        items.append({"title": title, "file": file, "desc": desc, "exists": p.exists()})

    extras = []
    for title, file in EXTRAS:
        if file.startswith("../"):
            p = (reports_dir / file).resolve()
        else:
            p = (reports_dir / file)
        extras.append({"title": title, "file": file, "exists": p.exists()})

    html_out = (HTML_TEMPLATE
        .replace("__NOW__", now)
        .replace("__REPORTS_JSON__", json.dumps(items, ensure_ascii=False))
        .replace("__EXTRAS_JSON__", json.dumps(extras, ensure_ascii=False))
    )

    (reports_dir / "index.html").write_text(html_out, encoding="utf-8")
    print("OK: reports/index.html")

if __name__ == "__main__":
    main()