#!/usr/bin/env bash
# Makes the public demo from the real console and approver pages:
#   apps/console-demo/build.sh OUT_DIR
# OUT_DIR is a plain Next.js project with the server API removed and every
# request answered in the visitor's own tab by demo.js. Deploy it with
# `vercel deploy` from OUT_DIR. The console itself is not changed.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
out="${1:?usage: build.sh OUT_DIR}"
mkdir -p "$out"
rsync -a --delete --exclude node_modules --exclude .next --exclude .vercel --exclude '.claude' --exclude .impeccable --exclude .omc --exclude .gstack --exclude '.env*' \
  --exclude tests --exclude '*.tsbuildinfo' --exclude bun.lock "$here/../console/" "$out/"
rm -rf "$out/src/app/console-api" "$out/src/app/custody-api"
mkdir -p "$out/public/approver/pkg" "$out/public/approver/fonts"
{ printf 'const DATA = '; cat "$here/data.json"; printf ';\n'; cat "$here/demo.js"; } > "$out/public/demo.js"
printf '{ "framework": "nextjs" }\n' > "$out/vercel.json"
cp "$here/approver-stub.js" "$out/public/approver/pkg/oic_approval_web.js"
cp "$out/src/app/fonts/geist-latin-wght-normal.woff2" "$out/public/approver/fonts/geist.woff2"
cp "$out/src/app/fonts/geist-mono-latin-wght-normal.woff2" "$out/public/approver/fonts/geist-mono.woff2"
python3 - "$here/../approval-web/web" "$out" <<'PY'
import re, sys
web, out = sys.argv[1:]
def edit(source, target, *changes):
    text = open(source).read()
    for old, new in changes:
        assert old in text, f"{source}: not found: {old[:60]}"
        text = text.replace(old, new)
    open(target, "w").write(text)
NOTE = "Demo wallet. All the money here is made up."
edit(f"{web}/app.js", f"{out}/public/approver/app.js",
     ('"/pkg/', '"/approver/pkg/'), ('"/install/', '"/approver/install/'), ("`/api/", "`/approver/api/"), ('"/api/', '"/approver/api/'),
     ("Recomputed in this page from the signed package bytes. Check it before you approve.", "Check it before you approve."))
edit(f"{web}/style.css", f"{out}/public/approver/style.css", ('url("/fonts/', 'url("/approver/fonts/'))
page = open(f"{web}/index.html").read()
page, n = re.subn(r'<p class="hint lead">.*?</p>', '<p class="hint lead">In the real wallet this page is separate: it rechecks the transfer itself and signs with a key only you hold. This demo signs nothing.</p>', page, flags=re.S)
assert n == 1
for old, new in (('href="/style.css"', 'href="/approver/style.css"'),
                 ('<script type="module" src="/app.js">', '<script src="/demo.js"></script>\n  <script type="module" src="/approver/app.js">'),
                 ("<h2>Recomputed from the package</h2>", "<h2>Details</h2>"),
                 ("<h1>Approve a transfer</h1>", f'<h1>Approve a transfer</h1>\n    <p class="hint">{NOTE}</p>')):
    assert old in page, old
    page = page.replace(old, new)
open(f"{out}/public/approver/index.html", "w").write(page)
edit(f"{out}/src/app/layout.tsx", f"{out}/src/app/layout.tsx",
     ('<body className="antialiased">', '<head>\n        <script src="/demo.js" />\n      </head>\n      <body className="antialiased">\n        <p className="border-b px-4 py-2 text-center text-sm text-muted-foreground">' + NOTE + "</p>"))
# One visitor plays everyone, so they may approve what they created.
edit(f"{out}/src/components/transfer-ledger.tsx", f"{out}/src/components/transfer-ledger.tsx",
     ("item.intent.proposer_credential_id === person", "false"))
edit(f"{out}/src/app/page.tsx", f"{out}/src/app/page.tsx", ('redirect("/setup")', 'redirect("/overview")'))
edit(f"{out}/src/proxy.ts", f"{out}/src/proxy.ts", ('process.env.OIC_CONSOLE_DEMO === "1"', "true"))
edit(f"{out}/next.config.ts", f"{out}/next.config.ts",
     ("  async headers() {", '  async rewrites() {\n    return { beforeFiles: [{ source: "/approver", destination: "/approver/index.html" }], afterFiles: [], fallback: [] };\n  },\n  async headers() {'))
PY
echo "Demo project ready in $out"
