"""仅使用内嵌样式的本地报告视图。所有外部文本均按纯文本重新转义。"""
from html import escape, unescape
import re


def render(markdown):
    def text(value):
        return escape(unescape(value.replace("**", "").strip()))

    result = ['''<!doctype html><html lang="zh-CN"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none';style-src 'unsafe-inline';base-uri 'none'">
<title>应急响应研判报告</title>
<style>
body{margin:auto;max-width:1180px;background:#f4f7f9;color:#193449;font:15px/1.75 "Microsoft YaHei",sans-serif;padding:24px 4% 80px}
main{background:white;border:1px solid #dce5ea;padding:26px 4%;border-radius:12px}
h1{font-size:26px;line-height:1.4}h2{font-size:19px;padding-top:16px;border-top:1px solid #d4dfe4;color:#135864}
p{margin:7px 0;overflow-wrap:anywhere}aside{padding:12px 18px;background:#fff5db;color:#794611;margin:12px 0}
section{overflow:auto;max-height:65vh}table{width:100%;border-collapse:collapse;font-size:14px}
td,th{text-align:left;vertical-align:top;padding:9px 12px;overflow-wrap:anywhere;border-bottom:1px solid #dce5ea;min-width:5em}
th{background:#194456;color:white;position:sticky;top:0}tr:nth-child(even){background:#f3f8f9}
header{color:#0b665f;font-weight:bold;letter-spacing:2px;padding:8px 0 16px}
@media print{body,main{padding:0;border:0;background:#fff}section{max-height:none;overflow:visible}tr{break-inside:avoid}th{color:black}}
</style><header>IR　/　离线分析　·　单主机</header><main>''']
    table = False
    for row in markdown.splitlines():
        if row.startswith("|") and row.endswith("|"):
            if re.fullmatch(r"[|-]+", row):
                continue
            tag = "td" if table else "th"
            if not table:
                result.append("<section><table>")
                table = True
            result.append("<tr>" + "".join(f"<{tag}>{text(v)}</{tag}>" for v in row[1:-1].split("|")) + "</tr>")
            continue
        if table:
            result.append("</table></section>")
            table = False
        if row.strip():
            for prefix, tag in (("## ", "h2"), ("# ", "h1"), ("> ", "aside"), ("", "p")):
                if row.startswith(prefix):
                    result.append(f"<{tag}>{text(row[len(prefix):])}</{tag}>")
                    break
    return "\n".join(result) + "</main></html>"
