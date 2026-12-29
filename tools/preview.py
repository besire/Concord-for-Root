"""Create a self-contained browser demo from the same WebUI as the module."""

from pathlib import Path
from source import VERSION

root = Path(__file__).resolve().parents[1]
src = root / "module/webroot"
demo = (root / "tools/demo.js").read_text(encoding="utf-8")
js = "\n".join(
    (src / name).read_text(encoding="utf-8") for name in ["manager.js", "app.js"]
)
html = (src / "index.html").read_text(encoding="utf-8")
assert f"Concord for Root · {VERSION}" in html
css = (src / "ui.css").read_text(encoding="utf-8")
js = (
    js.replace("window.ksu", "mockKSU")
    .replace("concord.root.ui.v1", "concord.preview.ui.v1")
    .replace('"ksu://icon/" + item.package', "mockKSU.icon(item.package)")
)
assert "ksu://" not in js and "window.ksu" not in js
# Seed the preview charts only. The real app starts with an empty history.

js = js.replace(
    'if (native) update("status");\nelse {',
    """if (native) {
  if (location.hash !== "#first-run") {
  previous = {up:23592910-192870,down:756285301-4985000,time:performance.now()-2500,uptime:5000};
  samples.up = [8,6,5,5,6,10,13,11,6,4,6,7,8,6,5,9,14,17,11,7,5,8,10].map(x=>x*8500);
  samples.down = [15,13,9,11,17,22,26,24,18,13,11,10,15,18,16,13,12,9,13,19].map(x=>x*122000);
  }
  $("preview").hidden=false;
  $("preview").textContent="示例数据";
  $("link").dataset.readonly="true";
  $("pasteContent").dataset.readonly="true";
  $("pasteContent").placeholder="预览仅使用内置节点，真实模块支持粘贴文本。";
  $("editLink").disabled=true;
  $("editLink").placeholder="预览不会修改订阅地址";
  $("editNote").textContent="仅修改示例配置，不会发送网络请求。";
  $("newAgent").placeholder="示例请求标识";
  $("link").placeholder="预览无需真实订阅";
  $("linkBox").querySelector("p").textContent="演示仅使用内置样例，不会读取订阅或文件。";
  $("fetchBtn").dataset.demo="true";
  $("fetchBtn").textContent="添加示例订阅";
  $("pick").textContent="添加示例文件";
  $("importText").textContent="导入示例节点";
  for(const id of ["pick","fetchBtn","importText"])$(id).onclick=()=>update("add",JSON.stringify({name:$("newName").value.trim(),agent:id==="fetchBtn"?$("newAgent").value.trim():"",remote:id==="fetchBtn",updateHours:id==="fetchBtn"?Number($("newHours").value):0,viaCurrent:id==="fetchBtn"&&$("newVia").getAttribute("aria-checked")==="true"}));
  update("status");
} else {""",
)
assert "示例数据" in js
html = html.replace(
    "default-src 'self'; img-src 'self' ksu:;",
    "default-src 'none'; img-src data:; style-src 'unsafe-inline'; script-src 'unsafe-inline';",
)
html = html.replace(
    '<link rel="stylesheet" href="ui.css" />', "<style>\n" + css + "\n</style>"
)
for name in ("manager.js", "app.js"):
    html = html.replace(f'<script defer src="{name}"></script>', "")
html = html.replace("</body>", "<script>\n" + demo + "\n" + js + "\n</script>\n</body>")
assert 'src="app.js"' not in html and 'href="ui.css"' not in html
dest = root / "dist/Concord-Preview.html"
dest.parent.mkdir(exist_ok=True)
dest.write_text(html, encoding="utf-8", newline="\n")
print(dest.name, len(html))
