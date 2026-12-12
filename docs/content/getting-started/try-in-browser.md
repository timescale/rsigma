---
description: "Run RSigma in your browser from the docs: a Linux terminal in the page, Run buttons on examples, a running daemon, and a second machine for streaming."
sandbox: scratch
---

# Try in the Browser

{{ added "unreleased" }}

Every page of this site can open a terminal running RSigma inside your browser tab. There is nothing to install: the docs ship a Linux kernel compiled to WebAssembly, a static RSigma build with every feature, and the files each page's examples use. Commands run on your machine, in the tab, and the virtual machines have no internet access.

## Open the sandbox

There are two ways in:

- **Try it live** in the page header opens the sandbox window. Press **Start** to boot the machines and get a shell in the page's workspace.
- **Run** on a code block (it appears next to **Copy** when you hover over the block) starts the sandbox if needed and runs the block in a terminal.

The first start downloads the kernel and then only the parts of the programs that the machines run, about 20 MB, and your browser caches them, so later visits start without downloading again. A command that uses a part of a program not run before fetches that part the first time. A machine boots in a few seconds.

The buttons only appear in browsers that support WebAssembly JavaScript Promise Integration (JSPI): Chrome and Edge 137 or later, Firefox 153 or later, and Safari 27 or later, including any browser on iOS and iPadOS 27. Other browsers show the docs without them.

## Workspaces

Each page names the workspace its examples run in, and the sandbox prepares it under `~/<name>` the first time a page needs it. Most pages share one workspace with Sigma rules under `rules/`, sample events such as `events.ndjson`, processing pipelines, and configuration files, so the commands on the page work as written. Some pages add to it:

| Workspace | What it adds |
| --- | --- |
| `daemon` | A detection daemon already running on port 9090, with its HTTP API, incidents, dispositions, and tap and tail streams enabled. |
| `streaming` | A NATS server with JetStream on the `endpoint` machine, reachable as `nats.internal` and `nats.example.com`, with TLS. |
| `taxii` | A TAXII threat intelligence store and an enricher that searches it. |
| `scratch` | An empty directory, for pages that create their own files, such as the [Quick Start](quick-start.md). |

## Saved sessions

When you switch to another browser tab, leave the site, or press **Stop**, the sandbox saves its machines in your browser's storage. The next **Start**, on this visit or a later one, resumes them in well under a second: your files, the services running in the background (such as a workspace's daemon or NATS server), and any links you cut are as you left them. Terminals reopen with fresh shells, so a program you ran in the foreground of a terminal is not running anymore.

A saved session lasts until the docs site is updated to a new build, which the sandbox cannot resume into, or until you discard it: **Reset** boots fresh machines with fresh workspaces and deletes the saved session, **Start fresh instead** on the start screen does the same, and the window's **⋯** menu has **Discard the saved session**. A saved session takes about 20 MB per machine.

A few examples cannot run in the sandbox, for example ones that download from the internet or query a PostgreSQL archive. Their **Run** button is disabled, and hovering over it says why.

## Two machines

The sandbox has two machines on a private network inside the tab:

- `soc` at `10.0.0.10` runs RSigma and is where terminals open by default.
- `endpoint` at `10.0.0.20` boots when a page needs it, such as the streaming pages, or when you add it from the window's menu. Pages use it as a log source and, in the streaming workspace, as the NATS server.

Each machine is also reachable by name from the other. A daemon on `soc` accepts events from `endpoint` when it listens on every interface (`--api-addr 0.0.0.0:9090`); the sandbox's configuration lets it serve plaintext without a token on this private network, to requests addressed to `soc`, `rsigma.internal`, `daemon.internal`, or `10.0.0.10`. It refuses other host names with HTTP 403. A daemon started without `--api-addr` listens on `127.0.0.1:9090`, as in the quick start, and is reachable only from `soc`.

To feed a daemon a steady stream of events, run `loggen` on either machine. It sends a workspace file's events at a chosen rate, to the daemon's HTTP intake or to a NATS subject:

```bash {sandbox="Sends to a daemon or NATS server that a streaming page starts first"}
# On soc: a daemon that endpoint can reach.
rsigma engine daemon -r rules/ --input http --api-addr 0.0.0.0:9090 &

# On endpoint: two events a second from events.ndjson to that daemon, retrying while it is unreachable.
loggen -r 2 -t http://soc:9090 events.ndjson

# Every event once, published to the endpoint's NATS server.
loggen -t nats://nats.internal:4222/events.app
```

The window's footer shows the two machines and the switch between them; click a machine there to cut its link to the switch, and click again to restore it. Cutting a link is a quick way to see how the daemon behaves when its input source goes away and comes back: with NATS input, the events published during the cut wait in JetStream and reach the daemon once the link is back.

## The window

The window floats over the page and follows you across pages, so you can read one page and run commands from another. Its controls:

- **Start** boots the machines, or resumes the saved session. **Stop** saves the machines and stops them, which frees their memory. **Reset** replaces them with fresh ones.
- **+ soc** and **+ endpoint** open more terminals on a machine.
- **×** hides the window, and the machines keep running. **−** minimizes it.
- The **⋯** menu adds the endpoint machine, clears the downloaded kernel and workspace files from the browser cache, discards the saved session, and shows the credits and the licenses of the software in the sandbox.

Each machine has one CPU and a few hundred megabytes of memory, so large corpora and benchmarks belong on a real host.

## Privacy

Everything runs in your browser tab. The kernel and programs download from this site, nothing you type leaves the browser, and the machines cannot reach the internet. The downloads stay in your browser's caches, and a saved session in its storage for this site, until you clear them in your browser settings. The window's menu clears the kernel and workspace files and discards the saved session. See [Privacy](../privacy.md).

## Credits

The sandbox runs on [unkernel](https://github.com/pithings/unkernel), by Pooya Parsa and the unkernel contributors, which compiles Linux to WebAssembly and runs it in a browser tab. The virtual switch and the two-machine setup follow [unLAB](https://github.com/gregbell/unlab), by Greg Bell. The window's **⋯** menu lists every program in the sandbox with its license and source.
