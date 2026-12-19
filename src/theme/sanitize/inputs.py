# Generates inputs.json, the kcSanitize vector inputs that record.sh runs through the oracle.
# Usage: python3 -I src/theme/sanitize/inputs.py src/theme/sanitize/inputs.json
import json, sys
v = []
add = v.append
# --- the 14 vectors of
for s in ["<div class=\"kc-logo-text\"><span>Keycloak</span></div>", "a'b=c@d+e`f{{g}}h\"i", "<b onclick=\"x\">B</b><i>",
          "a\u0001\u000b￾b`﹠，�\U0001f600\u007f\t～", "<a href=\"http://x.com/?a=1&b=2\">L</a>",
          "<a>no</a><font>f</font><font color=\"red\">r</font>", "<img src=\"x.png\"><img>", "<script>alert(1)</script>T",
          "<p style=\"color: red; position: fixed\">S</p>", "<div class=\"a b\" id=\"q\" title=\"t\">D</div><span>s</span>",
          "&lt;b&gt;x&amp;amp;y &copy; &#65;", "<DIV>u</DIV><br>x<hr/>", "<table><tr><td>c</td></tr></table>",
          "<ul><li>1<li>2</ul>", "Keycloak"]:
    add(s)
# --- entities
for s in ["&amp", "&ampx", "&amp;x", "&lt", "&ltx", "&notin;", "&notit;", "&not", "&noti", "&AElig;", "&AElig", "&aelig;",
          "&Aacute;&aacute;&acirc;", "&NotNestedGreaterGreater;", "&nGt;", "&bne;", "&fjlig;", "&ThickSpace;",
          "&zwnj;&zwj;&lrm;", "&unknown;", "&;", "&#;", "&#x;", "&#65", "&#x41", "&#x41g", "&#0;", "&#x0;", "&#128;",
          "&#x80;&#x9f;", "&#xd800;", "&#xDFFF;", "&#x110000;", "&#99999999999;", "&#1114111;", "&#X41;", "&#0065;",
          "&#x00000000041;", "&AMP;", "&LT;&GT;&QUOT;", "&Amp;", "&nbsp&nbsp;", "&copy2", "&euro;&pound;&yen;&cent;",
          "&alpha;&Beta;&gamma;&Omega;", "&hearts;&spades;", "&rarr;&larr;&harr;&rArr;", "&frac12;&frac14;&frac34;",
          "&sup2;&sup3;&deg;&plusmn;", "&times;&divide;", "&para;&sect;&middot;", "&lsquo;&rsquo;&ldquo;&rdquo;",
          "&bull;&prime;&Prime;", "&apos;", "&quot", "&gt", "&amp;amp;amp;amp;amp;amp;", "&amp;amp;amp;amp;amp;",
          "&amp;amp;amp;amp;", "&amp;lt;b&amp;gt;", "&#38;#60;b&#38;#62;x", "&#x26;lt;i&#x26;gt;y",
          "&lt;script&gt;alert(1)&lt;/script&gt;", "&lt;a href=&quot;http://x/&quot;&gt;l&lt;/a&gt;",
          "a &amp b", "&ampamp;", "&ltlt;", "&lt;;", "&&amp;", "&#38;&#38;", "&Ascr;&Bopf;", "&nvlt;", "&NewLine;x",
          "&Tab;y", "&excl;&num;&dollar;&percnt;", "&lpar;&rpar;&ast;&plus;&comma;&period;&sol;&colon;&semi;",
          "&equals;&quest;&commat;&lsqb;&bsol;&rsqb;&Hat;&lowbar;&grave;&lcub;&verbar;&rcub;",
          "<a title=\"&amp\">x</a>", "<a title=\"&ampx\">x</a>", "<a title=\"&notit\">x</a>", "<a title=\"&not=x\">x</a>",
          "<a title=\"&notx\">x</a>", "<div title=\"&lt;b&gt;\">t</div>", "<div title=\"a&#39;b\">t</div>",
          "<div title=\"&copy;2020\">t</div>", "<div title=\"&copy2020\">t</div>"]:
    add(s)
# --- encoding of output text
for s in ["a<b", "a>b", "a < b > c", "1 + 1 = 2", "x@y", "`tick`", "{{x}}", "{{{y}}}", "{ {", "}}", "{<!-- -->{",
          "tab\there", "line\nbreak", "cr\rlf\r\n", "nul\u0000x", "del\u007fx", "c1\u0080\u009fx", "bom﻿x",
          "﷐﷯x", "\U0001F600\U00010000\U0010FFFF", "\U0001FFFE\U0001FFFF", "  ",
          " nbsp", "​‌‍", "Ünïcödé ñ 漢字 한국어 العربية", "̀combining", "<<>>", "<", ">", "&", "\"'",
          "<<b>>", "</>", "< b>x", "<1>", "<-->", "<!>", "<?x?>y", "<!DOCTYPE html>z", "<![CDATA[c]]>d", "a<!---->b",
          "a<!-- c -->b", "a<!-- c ->b", "a<!--c", "a<!-->b", "a<!--->b", "a<!-- -- -->b", "a<!-- x --!>b",
          "<? php ?>e", "<!x y>f", "</ x>g", "</3>h", "a</b c=\"d\">e", "a</ b>e", "</b>x", "x</p>y", "x</br>y"]:
    add(s)
# --- malformed markup / balancing
for s in ["<b><i>x</b></i>", "<b><i>x</b>y</i>", "<p>a<p>b", "<p>a<div>b</div>c</p>", "<li>a", "<ul><li>a<ul><li>b</ul><li>c</ul>",
          "<ol><li>1<li>2</ol>", "<dl><dt>a<dd>b<dt>c<dd>d</dl>", "<table><td>x</table>", "<table>x<tr><td>y</td></tr></table>",
          "<table><tr><th>h<td>d</tr></table>", "<table><thead><tr><td>a</thead><tbody><tr><td>b</table>",
          "<table><tfoot><tr><td>f</tfoot></table>", "<table><colgroup><col span=\"2\"></colgroup><tr><td>a</td></tr></table>",
          "<table><caption>c</caption><tr><td>a</td></tr></table>", "<td>x</td>", "<tr><td>x</td></tr>", "<th>x</th>",
          "<tbody><tr><td>q</td></tr></tbody>", "<col>", "<colgroup>x</colgroup>", "<table><table><tr><td>n</table></table>",
          "<table><tr><td><table><tr><td>n</td></tr></table></td></tr></table>", "<h1>a<h2>b</h2></h1>", "<h1><p>x</h1>",
          "<b><p>x</p></b>", "<i><div>x</div></i>", "<span><div>x</div></span>", "<a href=\"/x\"><a href=\"/y\">n</a></a>",
          "<a href=\"/x\"><div>z</div></a>", "<font color=\"red\"><p>x</p></font>", "<center><p>x</center>y",
          "<blockquote><p>q</blockquote>", "<pre>\na\n b</pre>", "<pre>\n\nx</pre>", "<pre>x\n</pre>", "<code>a<b>b</b></code>",
          "<label for=\"x\">l<label>m</label></label>", "<fieldset><legend>l</legend>f</fieldset>", "<legend>x</legend>",
          "<map name=\"m\">x</map>", "<noscript>ns</noscript>", "<noscript><b>x</b></noscript>", "<b>" * 3 + "x",
          "</b></i>x<b>", "<p></p>", "<b></b>", "<span></span>", "<div></div>", "<i/>x", "<b/>y</b>", "<div/>z",
          "<br/><br /><br>", "<br>x</br>", "<hr>", "<img src=\"a.png\"/>", "<img src=\"a.png\">text</img>", "<p><hr></p>",
          "<p><table><tr><td>x</td></tr></table></p>", "<ul>x<li>y</li></ul>", "<ul><p>x</p></ul>", "<li><p>a<li>b",
          "<sub><sup>x</sub></sup>", "<strike><u>x</strike>", "<small><big>x</small></big>", "<em><strong>x</em>",
          "<b>" * 300 + "deep", "<div>" * 260 + "deep", "<p>" * 5 + "x", "<a href=\"/x\">a<b>b</a>c</b>",
          "<B>x</b>", "<Span CLASS=\"c\">x</SPAN>", "<b\n>x</b>", "<b\t>x</b\t>", "<b >x</b >", "<b/ >x", "<b x>y</b>"]:
    add(s)
# --- dropped / text-free elements
for s in ["<style>p{}</style>after", "<script>a</script>b", "<SCRIPT>a</SCRIPT>b", "<script>a</scrip>b", "<script>a",
          "<script>a</script x>b", "<script><!--</script>-->c", "<title>t</title>x", "<textarea><b>t</b></textarea>x",
          "<xmp><b>x</b></xmp>y", "<iframe src=\"x\">i</iframe>y", "<object>o</object>y", "<embed src=\"e\">y",
          "<noembed>n</noembed>y", "<noframes>n</noframes>y", "<plaintext><b>x</b>", "<template><b>t</b></template>y",
          "<listing>l</listing>y", "<math><mi>x</mi></math>y", "<svg><script>a</script><text>t</text></svg>y",
          "<form><input name=\"x\"></form>y", "<button>b</button>", "<select><option>o</select>", "<video>v</video>",
          "<body>b</body>", "<html><head><title>t</title></head><body>x</body></html>", "<head>h</head>x", "<base href=\"x\">y",
          "<meta charset=\"x\">y", "<link rel=\"x\">y", "<frameset>f</frameset>", "<marquee>m</marquee>", "<blink>x</blink>",
          "<custom-el>x</custom-el>", "<x:y>z</x:y>", "<svg:a>x</svg:a>", "<style>a</style><style>b</style>c",
          "<script>if (a<b) x</script>c", "<script>document.write('</scr'+'ipt>')</script>d", "<style><b>x</b>",
          "<noscript><script>a</script>b</noscript>", "<textarea>a</textarea>", "<p><script>x</script></p>",
          "<div><style>.x{}</style>y</div>", "<iframe>a</iframe>", "<applet>x</applet>", "<nobr>x</nobr>", "<wbr>x"]:
    add(s)
# --- attributes
for s in ["<div id=\"a b\">x</div>", "<div id=\"\">x</div>", "<div id=\"a:b.c-d_e\">x</div>", "<div class=\"\">x</div>",
          "<div class=\"a;b\">x</div>", "<div lang=\"en\">x</div>", "<div lang=\"e\">x</div>", "<div lang=\"en-US\">x</div>",
          "<div title=\"\">x</div>", "<div title=\"a<b\">x</div>", "<div title=\"x&quot;y\">x</div>", "<div title=\"[a]!(b)\">x</div>",
          "<div title='single'>x</div>", "<div title=unquoted>x</div>", "<div title=un\"quoted>x</div>", "<div title=\"a\"b>x</div>",
          "<div title=\"a\"title=\"b\">x</div>", "<div id=\"a\" id=\"b\">x</div>", "<div ID=\"A\">x</div>", "<div id>x</div>",
          "<div id=>x</div>", "<div id = \"s\">x</div>", "<div id=\"x>y\">z</div>", "<div id='x\"y'>z</div>", "<div id=\"x'y\">z</div>",
          "<div id=foo.png\">z</div>", "<div id=\"foo.png>z</div>", "<div onclick=\"x\" id=\"k\">z</div>", "<p align=\"center\">x</p>",
          "<p align=\"CENTER\">x</p>", "<p align=\"middle\">x</p>", "<div align=\"center\">x</div>", "<label for=\"a\">x</label>",
          "<font color=\"#fff\">c</font>", "<font color=\"#ffff\">c</font>", "<font color=\"Red\">c</font>", "<font face=\"Arial, sans\">f</font>",
          "<font size=\"+1\">s</font>", "<font size=\"1.5\">s</font>", "<font size=\".5\">s</font>", "<font size=\"x\">s</font>",
          "<a name=\"n\">x</a>", "<a name=\"n m\">x</a>", "<a target=\"_blank\" href=\"/x\">t</a>", "<a target=\"_self\" href=\"/x\">t</a>",
          "<a target=\"_blank\">t</a>", "<a onclick=\"history.go(-1)\">b</a>", "<a onclick=\"javascript:history.go(-1)\">b</a>",
          "<a onclick=\"alert(1)\">b</a>", "<a nohref>x</a>", "<a nohref=\"nohref\">x</a>", "<a rel=\"x\" href=\"/y\">r</a>",
          "<a href=\"/y\" rel=\"noopener\">r</a>", "<a href=\"/y\" rel=\"nofollow\">r</a>", "<img alt=\"a b\" src=\"x.png\">",
          "<img alt=\"a<b\" src=\"x.png\">", "<img alt=\"\">", "<img alt=\"&amp;\">", "<img name=\"n\">", "<img border=\"0\" hspace=\"1\" vspace=\"2\">",
          "<img width=\"10\" height=\"50%\">", "<img width=\"10px\">", "<img align=\"left\">", "<table border=\"1\" cellpadding=\"2\" cellspacing=\"0\"><tr><td>x</td></tr></table>",
          "<table bgcolor=\"red\" background=\"/b.png\" align=\"center\" noresize=\"NORESIZE\" width=\"100%\"><tr><td>x</td></tr></table>",
          "<table><tr background=\"/b\" align=\"left\" valign=\"top\" charoff=\"2\" char=\".\"><td bgcolor=\"#123456\" abbr=\"a\" axis=\"x\" headers=\"h\" scope=\"rowgroup\" nowrap colspan=\"2\" rowspan=\"3\">x</td></tr></table>",
          "<table><tr><td char=\"ab\">x</td><td scope=\"cells\">y</td></tr></table>", "<table><colgroup span=\"2\" width=\"5%\" align=\"left\" valign=\"top\"><col span=\"1\" width=\"10\"></colgroup></table>",
          "<span style=\"\">x</span>", "<span id=\"s\">x</span>", "<b id=\"i\" class=\"c\" lang=\"de\" title=\"t\">x</b>", "<br class=\"c\">",
          "<hr id=\"h\" align=\"left\">", "<div data-x=\"1\" aria-label=\"a\" role=\"r\">x</div>", "<div xmlns=\"x\" xml:lang=\"en\">x</div>",
          "<div \"id\"=\"x\">y</div>", "<div =x>y</div>", "<div a=\"1\"b=\"2\">y</div>", "<div id=\"a\"/>y", "<div / id=\"a\">y</div>",
          "<div id=\"a\nb\">x</div>", "<div title=\"a\nb\tc\">x</div>", "<div title=\"&#10;\">x</div>", "<div class=\"a b\">x</div>",
          "<div title=\"\u0000\">x</div>", "<div title=\"{{x}}\">x</div>", "<div title=\"a=b+c@d`e\">x</div>"]:
    add(s)
# --- URLs
for s in ["<a href=\"javascript:alert(1)\">j</a>", "<a href=\"JAVASCRIPT:alert(1)\">j</a>", "<a href=\"java\nscript:alert(1)\">j</a>",
          "<a href=\" javascript:x\">j</a>", "<a href=\"data:text/html,x\">d</a>", "<a href=\"vbscript:x\">v</a>", "<a href=\"https://x.com\">h</a>",
          "<a href=\"HTTP://X.COM\">h</a>", "<a href=\"ftp://x.com/f\">f</a>", "<a href=\"ftps://x.com/f\">f</a>", "<a href=\"mailto:a@b.c\">m</a>",
          "<a href=\"MAILTO:a@b.c\">m</a>", "<a href=\"tel:123\">t</a>", "<a href=\"//x.com/a\">p</a>", "<a href=\"/a/b?c=d&e=f#g\">r</a>",
          "<a href=\"a..b\">d</a>", "<a href=\"../up\">u</a>", "<a href=\"#frag\">f</a>", "<a href=\"#a-b\">f</a>", "<a href=\"?q=1\">q</a>",
          "<a href=\"http://x.com/a b\">s</a>", "<a href=\" http://x.com/ \">s</a>", "<a href=\"http://x.com/(p)\">p</a>",
          "<a href=\"http://x.com/a'b\">q</a>", "<a href=\"http://x.com/a\"b\">q</a>", "<a href=\"http://x.com/a<b\">q</a>",
          "<a href=\"http://x.com/a{b}\">q</a>", "<a href=\"http://\">e</a>", "<a href=\"http://-x\">e</a>", "<a href=\"x:y\">e</a>",
          "<a href=\"a/b:c\">e</a>", "<a href=\"a?b:c\">e</a>", "<a href=\"a#b:c\">e</a>", "<a href=\"\">e</a>", "<a href>e</a>",
          "<a href=\"&#106;avascript:x\">e</a>", "<a href=\"http://x.com/&amp;\">e</a>", "<a href=\"http://x.com/?a=1&amp;b=2\">e</a>",
          "<a href=\"/x\" href=\"/y\">e</a>", "<a href=\"http://x.com/ü\">e</a>", "<a href=\"http://ü.com/\">e</a>", "<a href=\"/a=b\">e</a>",
          "<a href=\"/a+b\">e</a>", "<a href=\"/a@b\">e</a>", "<a href=\"/a%20b\">e</a>", "<a href=\"/a\\b\">e</a>", "<a href=\"/a;b\">e</a>",
          "<a href=\"/a...b\">e</a>", "<a href=\"/a....b\">e</a>", "<a href=\"/a&#61;b\">e</a>", "<a  href=\"/x\"  >w</a>",
          "<img src=\"javascript:x\">", "<img src=\"http://x.com/i.png\">", "<img src=\"data:image/png;base64,AAA\">", "<img src=\"//x/i.png\">",
          "<div title=\"t\" href=\"/x\">y</div>", "<a href=\"/x\" title=\"a href=&quot;b..c&quot;\">t</a>", "x href=\"a..b\" y",
          "<a href=\"http://a.com/\"></a>", "<a href=\"/x\" id=\"i\">i</a>"]:
    add(s)
# --- CSS
for s in ["color:red", "color: red", "COLOR: RED", "color: #FFF", "color: #ffffff", "color: #ff", "color: rgb(1,2,3)", "color: rgb(1, 2, 3)",
          "color: rgba(1,2,3,0.5)", "color: hsl(120, 50%, 50%)", "color: transparent", "color: inherit", "color: currentColor",
          "color: red !important", "color: red ! important", "color:red;color:blue", "color:;", ";;color:red;;", "color", ":red", "color:red;x",
          "background-color: yellow", "background: url(x.png)", "background: red url(x.png)", "background-image: url(http://x/y.png)",
          "background: red", "font-weight: bold", "font-weight: 700", "font-style: italic", "font-size: 12px", "font-size: 1.5em",
          "font-size: -1px", "font-size: 12", "font-size: x-large", "font-size: 120%", "font-family: Arial, sans-serif",
          "font-family: 'Times New Roman', serif", "font-family: \"Courier New\"", "font: bold 12px/1.5 Arial", "font: 12px Arial",
          "text-align: center", "text-align: justify", "text-decoration: underline line-through", "text-transform: uppercase",
          "text-indent: 1em", "line-height: 1.5", "line-height: 20px", "letter-spacing: 1px", "word-spacing: 2px", "vertical-align: top",
          "vertical-align: -2px", "white-space: nowrap", "white-space: pre-wrap", "border: 1px solid black", "border: 1px solid #000",
          "border-top: 1px dotted red", "border-color: red blue", "border-style: dashed", "border-width: thin", "border-radius: 4px",
          "margin: 0", "margin: 0 auto", "margin: 1px 2px 3px 4px", "margin: 1px 2px 3px 4px 5px", "margin-top: -1em",
          "padding: 10px", "padding-left: 5%", "width: 100px", "width: 50%", "height: auto", "max-width: 10px", "min-height: 1px",
          "display: none", "display: block", "display: flex", "display: inline-block", "display: table-cell", "float: left", "clear: both",
          "position: absolute", "position: relative", "top: 0", "left: 10px", "z-index: 10", "overflow: hidden", "visibility: hidden",
          "opacity: 0.5", "cursor: pointer", "list-style-type: disc", "list-style: none", "list-style-image: url(x)", "content: 'x'",
          "behavior: url(x.htc)", "expression(alert(1))", "width: expression(alert(1))", "color: expression(alert(1))", "-moz-binding: url(x)",
          "color: red; background: url(javascript:alert(1))", "background: url('javascript:x')", "color: \\72 ed", "color: r\\ed", "col\\or: red",
          "color: red /* c */", "/* c */ color: red", "color: /* c */ red", "color: red}", "color: red; } a { color: blue",
          "color: red; @import url(x)", "@import 'x'; color: red", "color: red<", "color: \"red\"", "color: 'red'", "font-family: a;b",
          "text-align: left; text-align: right", "unicode-bidi: bidi-override", "direction: rtl", "table-layout: fixed", "border-collapse: collapse",
          "caption-side: top", "empty-cells: show", "outline: 1px solid red", "text-shadow: 1px 1px red", "box-shadow: 1px 1px red",
          "transform: rotate(1deg)", "transition: all 1s", "color: RED", "font-weight: BOLD", "font-family: ARIAL", "margin: 1PX",
          "width: 1e3px", "width: +1px", "width: .5px", "width: 1.px", "width: 0.0px", "width: 1in", "width: 1cm", "width: 1pt", "width: 1rem",
          "width: 1vw", "width: calc(1px + 2px)", "color: #abcdef12", "color: #ab", "color: ##fff", "color: red blue", "color: 12",
          "font-size: 12px; font-size: 13px", "COLOR:red", "Color: Red", "color :red", "color : red ;", " color : red ", "color:\tred",
          "color:\nred", "background-color: rgb(300, -1, 2)", "background-color: rgb(10%, 20%, 30%)", "color: rgb(1 2 3)",
          "font-family: \"a\\\"b\"", "font-family: 'a\"b'", "font-family: x\\,y", "font-family: Arial !important", "text-decoration: blink",
          "border: none", "border: 0", "border-bottom: 2px double", "background-position: 0 0", "background-repeat: no-repeat",
          "background-attachment: fixed", "font-variant: small-caps", "text-align: start", "color: red\;", "color: red;\\",
          "color: u+0-ff", "color: U+0041", "font-family: üml", "color: ü"]:
    add("<span style=\"" + s.replace("&", "&amp;").replace("\"", "&quot;") + "\">x</span>")
add("<p style='color: \"red\"'>x</p>")
add("<div style=\"color: red\" style=\"color: blue\">x</div>")
add("<a href=\"/x\" style=\"color: red\">x</a>")
add("<font style=\"color: red\">x</font>")
add("<img style=\"width: 10px\">")
add("<img style=\"position: absolute\">")
add("<span style>x</span>")
add("<span style=\"color: red\"></span>")

# --- more targeted cases
for s in ["<select><option>a<option>b</select>x", "<select>t</select>", "<ol>text</ol>", "<ul><span>s</span></ul>",
          "<table><span>x</span></table>", "<table> <tr> <td> a </td> </tr> </table>", "<ul> <li>a</li> </ul>",
          "<b>bold<p>para</b>after</p>", "<i><b>x</i>y</b>z", "<a href=\"/1\">1<p>2</a>3", "<font color=\"red\"><div>x</font>y</div>",
          "<h1>a</h2>b", "<h3>a</h1>b", "<h1><h2>x</h2></h1>", "<p><li>x</p>", "<li>a</li></ul>", "<p>a</p></p>", "</p>",
          "<dd>x<dt>y", "<table><tr><td><p>x</td></tr></table>", "<table><td><table><td>x</table></table>",
          "<caption>c</caption>", "<thead><tr><th>h</th></tr></thead>", "<table><col><col></table>", "<colgroup><col></colgroup>",
          "<b><table><tr><td>x</td></tr></table></b>", "<span><table><tr><td>x</td></tr></table></span>",
          "<noscript><p>x</p></noscript>after", "<noscript>a<noscript>b</noscript>c</noscript>d", "<noembed><b>x</b></noembed>y",
          "<object><b>x</b></object>y", "<map><area href=\"x\"></map>", "<map name=\"m\"><b>x</b></map>", "<label><input>x</label>",
          "<fieldset><legend>a<legend>b</fieldset>", "<a href=\"/x\"><img src=\"/i.png\"></a>", "<a href=\"/x\"><b>bold</b></a>",
          "<a href=\"/a\">a<a href=\"/b\">b</a>c</a>", "<a href=\"/a\"><div><a href=\"/b\">b</a></div></a>",
          "<em>a<em>b</em>c</em>", "<strong>" * 3 + "x" + "</strong>" * 3, "<u>a<s>b</u>c</s>", "<big>a<small>b</big>c</small>",
          "<center>a<center>b</center>c</center>", "<div><center>x</div>y</center>", "<pre><pre>x</pre></pre>",
          "<code><pre>x</pre></code>", "<blockquote>a<blockquote>b</blockquote>c", "<sub>a<div>b</div>c</sub>",
          "<cite><p>x</p></cite>", "<samp>a\nb</samp>", "<hr><hr/>x<hr />", "<br/>x<br>y</br>z", "<img><img/>x",
          "<p>a<br>b<hr>c</p>", "<div>a</div  >b", "<div>a</DIV>b", "<div >a</div\n>b", "<div\n\nid=\"x\">y</div>",
          "<div id=\"x\"id=\"y\">z</div>", "<div id='a'class='b'>z</div>", "<div id=a class=b>z</div>", "<div id=a/>z",
          "<div id=a/ class=b>z</div>", "<div class=a b c>z</div>", "<div class=\"a\" checked class=\"b\">z</div>",
          "<div title=a nowrap title=b>z</div>", "<td nowrap>x</td>", "<table><tr><td nowrap>x</td></tr></table>",
          "<table><tr><td nowrap=\"\">x</td></tr></table>", "<a href=\"/x\" target=_blank>y</a>", "<a href=\"/x\" target=\"_BLANK\">y</a>",
          "<a href=\"/x\" REL=\"x\">y</a>", "<a HREF=\"/x\">y</a>", "<a href='/x'>y</a>", "<a href=/x>y</a>", "<a href=/x/>y</a>",
          "<a href=\"/x\"/>y", "<a href=\"/x\" name=\"n\" id=\"i\" class=\"c\" title=\"t\" lang=\"en\">y</a>",
          "<a href=\"/x\" style=\"color:red\">y</a>", "<a href=\"http://x.com/a(b)\">y</a>", "<a href=\"/a{b}\">y</a>",
          "<a href=\"/a%2e%2e/b\">y</a>", "<a href=\"/a..b..c\">y</a>", "<a href=\"/a=b&c=d\">y</a>", "<a href=\"mailto:x@y.z?subject=a b\">m</a>",
          "<a href=\"http://x.com/é\">y</a>", "<a href=\"։x\">y</a>", "<a href=\"x∶y\">y</a>", "<a href=\"a\tb\">y</a>",
          "<a href=\"a\nb\">y</a>", "<a href=\"&#x20;/x\">y</a>", "<a href=\" /x\">y</a>", "<img src=\"/a b.png\">",
          "<img src=\"/a.png\" alt=\"&#39;q&#39;\">", "<img src=\"/a.png\" alt=\"&amp;12;\">", "<img src=\"/a.png\" alt=\"a&12;b\">",
          "<img src=\"/a.png\" alt=\"x\" alt=\"y\">", "<img src=\"/a.png\" width=\"1\" width=\"2\">", "<img src=\"/a.png\" name=\"$n\">",
          "<p align=\"justify\" align=\"left\">x</p>", "<font size=\"-2\" face=\"a_b\" color=\"#ABC\">x</font>",
          "<font face=\"Times New Roman\">x</font>", "<font face=\"é\">x</font>", "<label for=\"a b\">x</label>",
          "<td align=\"char\" char=\"\" charoff=\"50%\">x</td>", "<table><tr><td char=\"\U0001F600\">x</td></tr></table>",
          "<table><tr><td char=\"é\">x</td></tr></table>", "<table><tr><td headers=\"a b\">x</td></tr></table>",
          "<table><tr><td scope=\"ROW\">x</td></tr></table>", "<table><tr><th abbr=\"a,b\" axis=\"x_y\">x</th></tr></table>",
          "<table cellspacing=\"1.5\" border=\"-1\"><tr><td>x</td></tr></table>", "<table noresize><tr><td>x</td></tr></table>",
          "<table background=\"http://x/b.png\"><tr><td>x</td></tr></table>", "<table background=\"/b(1).png\"><tr><td>x</td></tr></table>",
          "<div lang=\"abcdefghijklmnopqrstu\">x</div>", "<div lang=\"abcdefghijklmnopqrst\">x</div>", "<div class=\"é\">x</div>",
          "<div title=\"éè 中\">x</div>", "<div title=\"a;b\">x</div>", "<div title=\"a b\">x</div>",
          "<div title=\"\U0001F600\">x</div>", "<div title=\"x`y\">x</div>", "<div class=\"a`b\">x</div>", "<span title=\"`\">x</span>",
          "<div id=\"a\" title=\"id\" id=\"b\">x</div>", "<div title=\"class\" class=\"c\">x</div>", "<div class=\"x\" lang=\"class\" class=\"y\">x</div>",
          "<div id=\"1\" id=\"2\" id=\"3\">x</div>", "<b title=\"t\" title=\"u\">x</b>", "<p style=\"color:red\" style=\"color:blue\">x</p>",
          "<span style=\"color:red\" title=\"style\" style=\"x\">y</span>",
          "x &amp;lt; y", "&#60;b&#62;bold&#60;/b&#62;", "&#x3C;i&#x3E;it&#x3C;/i&#x3E;", "&lt;img src=x onerror=alert(1)&gt;",
          "&amp;#60;script&amp;#62;", "&amp;amp;lt;b&amp;amp;gt;x", "&lt;&lt;b&gt;&gt;", "&lt;/b&gt;", "a&#10;b&#13;c&#9;d", "&#x1F600;",
          "&#xD83D;&#xDE00;", "&#55357;&#56832;", "&#xFFFE;&#xFFFF;", "&#x1FFFE;", "&#xFDD0;", "&#x7F;&#x80;", "&#x2028;",
          "&#x1FEF;", "&#xFE60;&#xFE5F;", "&#x93A;&#x200C;&#x93E;", "a‌ाb", "‌ा", "x‌অy",
          "x‌ైy", "x‌ాy", "&ThinSpace;&VeryThinSpace;", "&Kopf;&kopf;", "&lang;&rang;", "&LeftArrow;&leftarrow;",
          "&amp;&lt;&gt;&quot;&apos;&nbsp;&iexcl;&cent;&pound;&curren;&yen;&brvbar;&sect;&uml;&copy;&ordf;&laquo;&not;&shy;&reg;&macr;",
          "&Agrave&Aacute&Acirc&Atilde&Auml&Aring&AElig&Ccedil", "&agravex", "&ampamp", "&ltb&gtc", "&gt;&gtx&gt;",
          "&quot;x&quot", "&notin;&notinva;&notin", "&prop;&propto;&prod;", "&sup;&sup1;&supe;&sup1x", "&yuml&yumlx",
          "<a title=\"&notin\">x</a>", "<a title=\"&notin=\">x</a>", "<a title=\"&amp=\">x</a>", "<a title=\"&amp;=\">x</a>",
          "<a title=\"&lt1\">x</a>", "<a title=\"&ltx\">x</a>", "<a title=\"&lt-\">x</a>", "<a title=\"&lt_\">x</a>",
          "<div title=\"&#x41\">x</div>", "<div title=\"&#65x\">x</div>", "<div title=\"&#65;x\">x</div>",
          "{{x}}<b>{{y}}</b>", "{", "{{", "{{{", "a{", "<b>{</b>", "<b title=\"{{\">x</b>", "<b title=\"{\">x</b>",
          "x<!-- c -->{{y", "<p>{{</p>", "{\n{", "{ {"]:
    add(s)
# --- more CSS
for s in ["color: rgb(255, 0, 0)", "color: RGB(1,2,3)", "color: rgb(1,2)", "color: rgb(1,2,3,4)", "color: rgb(a,b,c)",
          "color: rgb( 1 , 2 , 3 )", "color: rgb(-1, 2, 3)", "color: rgb(1%, 2%, 3%)", "color: hsla(1, 2%, 3%, .5)",
          "color: rgb(1,2,3", "color: rgb(1,2,3))", "color: rgb((1,2,3))", "color: url(x)", "color: calc(1px)",
          "background: rgb(1,2,3) url(x.png) no-repeat", "background: #fff", "background-color: #FFFFFF", "background: none",
          "border: 1px solid rgb(1,2,3)", "border-left: thin dashed #abc", "border-spacing: 2px", "border-radius: 1px 2px",
          "font-family: Arial", "font-family: arial, helvetica", "font-family: 'Arial'", "font-family: \"Times New Roman\", Times",
          "font-family: Times New Roman", "font-family: a b c", "font-family: serif sans-serif", "font-family: 'a' 'b'",
          "font-family: '1a'", "font-family: 'a-b'", "font-family: 'a_b'", "font-family: '<b>'", "font-family: 'a\\'b'",
          "font-family: ''", "font-family: 'ab'", "font-family: inherit", "font-family: Arial !important",
          "font: italic bold 12px/30px Georgia, serif", "font: 1em 'Lucida Grande'", "font-size: medium", "font-size: smaller",
          "font-weight: 100", "font-weight: 950", "font-weight: lighter", "font-style: oblique", "font-stretch: condensed",
          "letter-spacing: -1px", "letter-spacing: normal", "line-height: normal", "line-height: 150%", "line-height: -1",
          "text-align: -moz-center", "-moz-text-align: center", "-webkit-border-radius: 3px", "-ms-filter: x", "-o-text-overflow: ellipsis",
          "-moz-opacity: 0.5", "-webkit-box-shadow: 1px 1px red", "-x-color: red", "--color: red", "-moz-color: red",
          "text-overflow: ellipsis", "text-indent: -10px", "word-wrap: break-word", "word-break: break-all", "overflow-x: auto",
          "max-width: 100%", "min-width: 0", "height: -1px", "width: -10%", "width: 10e2px", "width: 1E1px", "width: 1e-1px",
          "width: 00012px", "width: 12.500px", "width: 0.0", "width: -0", "width: +0px", "width: 1 px", "width: 1 em", "width: 1 foo",
          "width: 1foo", "width: 1PX", "width: 1Em", "margin: -1px", "margin: auto auto", "padding: -1px", "padding: 1px -2px",
          "color: red; color: blue", "color: red;;; color: blue", "color: red ; ; color: blue", "x: y; color: red", "color red; color: blue",
          "{color: red}", "color: red {x}", "(color: red)", "[color: red]", "color: [red]", "color: (red)", "color: {red}",
          "color: red, blue", "color: red/blue", "color: red / blue", "color: red;/*x*/color:blue", "color: red <!-- x --> blue",
          "color: red --> x", "<!-- color: red -->", "color: red // comment", "color: \\000072ed", "color: \\72 \\65 \\64",
          "color: \\r\\e\\d", "color: re\\\nd", "font-family: \"a\\\nb\"", "font-family: 'a\nb'", "font-family: 'unterminated",
          "font-family: \\'a", "font-family: \\61 b", "font-family: \\110000", "font-family: \\d800", "font-family: \\0",
          "background: url(\"x.png\")", "background: url( 'x.png' )", "background: url(x y)", "background: url()", "background: url(",
          "background: URL(x)", "background: u\\rl(x)", "list-style: url(x) disc", "cursor: url(x), auto", "cursor: hand",
          "color: #12", "color: #1234", "color: #12345", "color: #1234567", "color: #ggg", "color: #f0f0f0f0", "color: #FfF",
          "color: @red", "color: $red", "color: ~red", "color: red^", "color: a|b", "color: a||b", "color: a~=b", "color: .5",
          "color: .red", "color: -red", "color: _red", "color: é", "color: ​", "color: ﻿red", "color: U+0-7F",
          "unicode-range: U+0025-00FF", "unicode-range: u+4??", "z-index: -1", "z-index: auto", "opacity: .5", "opacity: 50%",
          "clip: rect(1px, 2px, 3px, 4px)", "clip: rect(1px 2px 3px 4px)", "zoom: 1", "filter: alpha(opacity=50)", "quotes: '<' '>'",
          "content: \"x\"", "counter-reset: x", "page-break-after: always", "orphans: 2", "speak: none", "volume: loud",
          "text-decoration: underline overline", "text-decoration-line: underline", "text-shadow: none", "vertical-align: 10%",
          "vertical-align: super", "white-space: pre-line", "direction: ltr", "border-collapse: separate", "table-layout: auto",
          "border-top-color: red", "border-top-style: solid", "border-top-width: 1px", "outline-color: invert", "outline: 0",
          "box-shadow: inset 0 0 1px red", "box-shadow: 0 0 1px rgba(0,0,0,.5)", "background-position: center top",
          "background-position: 10% 20%", "background-repeat: repeat-x", "background-attachment: scroll",
          "list-style-position: inside", "list-style-type: lower-roman", "display: list-item", "display: inline-table",
          "visibility: collapse", "float: none", "clear: left", "position: static", "top: auto", "overflow: scroll", "overflow-y: hidden",
          "color:red!important", "color: red !IMPORTANT", "color: !important", "color: red!", "color: red important",
          "font-family: a !important b", "COLOR: RED; BACKGROUND-COLOR: BLUE", "Font-Family: Arial", "color: \t red \n ",
          "\ncolor: red\n", "color:red;", ";color:red", "color: red; x", "color: red; x:", "color: red; :", "color: red; 1: 2",
          "color:", "color: ;", ": ;", ";", " ", "", "a", "color: red;\u0000", "color: re\u0000d", "font-family: 'a\u0000b'",
          "width: 1px ", "width: 1px", "font-family: 'é'", "font-family: é", "font-family: '\U0001F600'",
          "font-family: \U0001F600x"]:
    add("<span style=\"" + s.replace("&", "&amp;").replace("\"", "&quot;") + "\">x</span>")
# --- seeded fuzz: random sequences of HTML-ish fragments
import random
rng = random.Random(239)
frags = ["<", ">", "</", "/>", "<!--", "-->", "<!", "<?", "?>", "=", "\"", "'", "`", " ", "\t", "\n", "&", ";", "#", "x",
         "&amp;", "&lt;", "&gt;", "&#", "&#x", "41", "lt", "amp", "nbsp", "{{", "}}", "{", "@", "+",
         "a", "b", "i", "p", "div", "span", "table", "tr", "td", "th", "tbody", "li", "ul", "ol", "dl", "dt", "dd", "font",
         "img", "br", "hr", "h1", "h2", "pre", "script", "style", "title", "textarea", "xmp", "noscript", "select", "option",
         "iframe", "svg", "math", "plaintext", "listing", "col", "colgroup", "caption", "label", "center", "em",
         " href=", " src=", " id=", " class=", " title=", " style=", " target=", " onclick=", " name=", " alt=", " align=",
         " color=", " width=", " rel=", " nowrap", "\"/x\"", "\"http://a.b/c?d=e&f=g\"", "\"javascript:x\"", "\"_blank\"",
         "\"color:red\"", "\"font-family:'a b'\"", "\"c d\"", "text", "Téxt", "中", "\U0001F600", "\u0000", "\u000b",
         ":", "(", ")", "%", "..", " "]
for _ in range(1200):
    n = rng.randint(1, 30)
    add("".join(rng.choice(frags) for _ in range(n)))

json.dump(v, open(sys.argv[1], "w"), ensure_ascii=False, indent=1)
print(len(v))
