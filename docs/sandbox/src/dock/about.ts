interface Notice {
  name: string;
  url: string;
  license: string;
  note: string;
}

const NOTICES: Notice[] = [
  { name: "RSigma", url: "https://github.com/timescale/rsigma", license: "MIT", note: "Built from the main branch with every feature." },
  {
    name: "Linux",
    url: "https://github.com/pithings/unkernel",
    license: "GPL-2.0",
    note: "The kernel, compiled to WebAssembly by unkernel. Its source and patches are in the unkernel repository.",
  },
  {
    name: "BusyBox",
    url: "https://github.com/pithings/unkernel",
    license: "GPL-2.0",
    note: "The base shell and tools in unkernel's initramfs. Source and build scripts are in the unkernel repository.",
  },
  {
    name: "GNU Bash 5.2.37",
    url: "https://sources.debian.org/src/bash/5.2.37-2/",
    license: "GPL-3.0-or-later",
    note: "Debian's static build (bash-static), for tab completion. The link is its source package.",
  },
  { name: "jq 1.8.2", url: "https://github.com/jqlang/jq/tree/jq-1.8.2", license: "MIT", note: "The official static release binary." },
  {
    name: "curl 8.24.0",
    url: "https://curl.se/download/curl-8.24.0.tar.gz",
    license: "curl",
    note: "Built statically from the release source with plain HTTP only, for the daemon API examples. The link is its source.",
  },
  {
    name: "NATS Server",
    url: "https://github.com/nats-io/nats-server",
    license: "Apache-2.0",
    note: "The official static release binary, on the endpoint machine.",
  },
  { name: "xterm.js", url: "https://github.com/xtermjs/xterm.js", license: "MIT", note: "The terminal in this window." },
];

export function aboutHtml(): string {
  const rows = NOTICES.map(
    (n) => `<li><a href="${n.url}" target="_blank" rel="noopener">${n.name}</a> <span class="rsx-license">${n.license}</span><br>${n.note}</li>`,
  ).join("");
  return `
    <h3>Credits</h3>
    <p>The sandbox runs on <a href="https://github.com/pithings/unkernel" target="_blank" rel="noopener">unkernel</a>, by Pooya Parsa and the unkernel contributors: Linux compiled to WebAssembly, running in this tab.</p>
    <p>The virtual switch and the two-machine setup follow <a href="https://github.com/gregbell/unlab" target="_blank" rel="noopener">unLAB</a>, by Greg Bell.</p>
    <h3>Privacy</h3>
    <p>Everything runs in this tab. The kernel and programs download from this site, and nothing you type leaves the browser. The machines have no internet access.</p>
    <p>When you leave the tab or press Stop, the machines are saved in this browser's storage for this site, so Start can resume them later. Reset, or Discard the saved session in this menu, deletes the saved copy.</p>
    <h3>Software in the sandbox</h3>
    <ul class="rsx-notices">${rows}</ul>`;
}
