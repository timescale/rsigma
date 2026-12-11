// Indents JSON without parsing it, so number literals such as 3.0 stay as
// the CLI printed them.
export function prettyJson(src: string): string {
  let out = "", depth = 0, inStr = false, esc = false;
  const nl = () => "\n" + "  ".repeat(depth);
  for (let i = 0; i < src.length; i++) {
    const c = src[i];
    if (inStr) {
      out += c;
      if (esc) esc = false;
      else if (c === "\\") esc = true;
      else if (c === '"') inStr = false;
    } else if (c === '"') {
      inStr = true;
      out += c;
    } else if (c === "{" || c === "[") {
      const close = c === "{" ? "}" : "]";
      if (src[i + 1] === close) { out += c + close; i++; }
      else { depth++; out += c + nl(); }
    } else if (c === "}" || c === "]") {
      depth--;
      out += nl() + c;
    } else if (c === ",") {
      out += "," + nl();
    } else if (c === ":") {
      out += ": ";
    } else if (c.trim()) {
      out += c;
    }
  }
  return out;
}
