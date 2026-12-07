---
description: "Set up the rsigma-lsp language server in Neovim, Helix, and Zed for Sigma rule diagnostics, code actions, completions, hover, and document symbols."
---

# Neovim, Helix, Zed

Any editor that speaks the [Language Server Protocol](https://microsoft.github.io/language-server-protocol/) can drive `rsigma-lsp`. This page covers the three you are most likely to use; the same pattern works for Emacs, Sublime Text, Kakoune, and anything else with an LSP client.

The capability matrix is the same as the [VS Code](vscode.md) extension: diagnostics, code actions, completions, hover, and document symbols. Differences are about how each editor surfaces them.

## Prerequisites

Install the server. Either:

```bash
cargo install --locked rsigma-lsp
```

or unpack `rsigma-lsp` from the [release archive](../getting-started/installation.md) (it ships alongside the `rsigma` CLI). Confirm it is on your `$PATH`:

```bash
rsigma-lsp --version
```

## Neovim

::: tabs
::: tab "Native vim.lsp.start" icon:terminal
The native LSP client needs the smallest setup. Drop this in your config (works as-is in Lua, no plugin manager required):

```lua
vim.api.nvim_create_autocmd('FileType', {
  pattern = { 'yaml', 'json' },
  callback = function()
    vim.lsp.start({
      name = 'rsigma-lsp',
      cmd = { 'rsigma-lsp' },
      root_dir = vim.fs.dirname(vim.fs.find({ '.rsigma-lint.yml', '.git' }, { upward = true })[1]),
    })
  end,
})
```

Restart Neovim, open a `.yml` Sigma rule, and `:LspInfo` should show `rsigma-lsp` attached.
:::
::: tab "nvim-lspconfig" icon:settings
If you use [`nvim-lspconfig`](https://github.com/neovim/nvim-lspconfig), register the server inline:

```lua
local configs = require('lspconfig.configs')

if not configs.rsigma then
  configs.rsigma = {
    default_config = {
      cmd = { 'rsigma-lsp' },
      filetypes = { 'yaml', 'json' },
      root_dir = require('lspconfig.util').root_pattern('.rsigma-lint.yml', '.git'),
      settings = {},
    },
  }
end

require('lspconfig').rsigma.setup({})
```
:::
:::

### Coexisting with `yaml-language-server`

If you also run [`yaml-language-server`](https://github.com/redhat-developer/yaml-language-server) for generic YAML support, both servers attach to the same buffer. That is fine, but you will see duplicate diagnostics for keys that the YAML schema does not know about. Two ways to silence the noise:

```lua
require('lspconfig').yamlls.setup({
  settings = {
    yaml = {
      validate = false,
      customTags = { '!!python/name' },
    },
  },
})
```

Or only attach `yaml-language-server` outside Sigma directories:

```lua
require('lspconfig').yamlls.setup({
  root_dir = function(fname)
    if fname:match('/rules/') or fname:match('%.sigma%.yml$') then
      return nil
    end
    return require('lspconfig.util').root_pattern('.git')(fname)
  end,
})
```

### Code actions and quick-fixes

Default bindings differ per distro; the canonical mapping is `vim.lsp.buf.code_action()`. In LazyVim and AstroNvim, `<leader>ca` is the standard. The {{ rsigma.lint.autofix }} fixable rules from the [Lint Rules reference](../reference/lint-rules.md) all surface as `quickfix`-kind actions marked `isPreferred`.

### Formatting

`rsigma-lsp` advertises whole-document and range formatting. Format the current buffer on demand:

```lua
vim.keymap.set('n', '<leader>f', function()
  vim.lsp.buf.format({ name = 'rsigma-lsp' })
end)
```

Format the current visual selection with `:'<,'>lua vim.lsp.buf.format({ name = 'rsigma-lsp' })`, or format on save:

```lua
vim.api.nvim_create_autocmd('BufWritePre', {
  pattern = { '*.yml', '*.yaml' },
  callback = function()
    vim.lsp.buf.format({ name = 'rsigma-lsp' })
  end,
})
```

The formatter keeps comments, anchors, tags, and directives, and refuses any rewrite that would change what a rule means. See [Formatting Rules](../guide/formatting-rules.md).

## Helix

Helix has built-in LSP support; just register the server:

```toml
# ~/.config/helix/languages.toml

[language-server.rsigma-lsp]
command = "rsigma-lsp"

[[language]]
name = "yaml"
language-servers = ["yaml-language-server", "rsigma-lsp"]
auto-format = true
```

Listing `yaml-language-server` first means generic YAML diagnostics come first in the picker; remove it if you want `rsigma-lsp` to be the only voice on Sigma files. The Helix code-action picker (`<space>a` by default) lists rsigma fixes alongside any other LSP's. With `auto-format = true`, `:format` and format-on-save use the first server that advertises formatting; remove `yaml-language-server` if you want rsigma to be the only formatter.

## Zed

Zed supports configuring a language server directly from `settings.json` (see [Configuring Languages](https://zed.dev/docs/configuring-languages)). Add the server in your `settings.json`:

```json
{
  "lsp": {
    "rsigma": {
      "binary": {
        "path": "rsigma-lsp"
      }
    }
  },
  "languages": {
    "YAML": {
      "language_servers": ["yaml-language-server", "rsigma"],
      "formatter": "language_server"
    }
  }
}
```

There is no Zed extension package; the inline config above is the supported path. `"formatter": "language_server"` routes formatting to the language server, so remove `yaml-language-server` if you want rsigma to be the only formatter.

## Emacs (`eglot`)

```elisp
(with-eval-after-load 'eglot
  (add-to-list 'eglot-server-programs
               '(yaml-mode . ("rsigma-lsp"))))
```

`lsp-mode` users can register the same with `lsp-register-client`; the API surface is the same as any other LSP.

## Sublime Text (`LSP` package)

In `Preferences -> Package Settings -> LSP -> Settings`:

```json
{
  "clients": {
    "rsigma-lsp": {
      "enabled": true,
      "command": ["rsigma-lsp"],
      "selector": "source.yaml"
    }
  }
}
```

## Troubleshooting

| Symptom | Fix |
|---------|-----|
| Server not attaching. | Check the editor's LSP log (`:LspLog` in Neovim, `~/.cache/helix/helix.log` in Helix, `Cmd+Shift+P -> zed: open log` in Zed). |
| `rsigma-lsp: command not found`. | Server binary not on `$PATH`. Use an absolute path in your editor config. |
| The server crashes on a specific rule. | Run `RUST_LOG=rsigma_lsp=debug rsigma-lsp` from the same shell your editor inherits, reproduce, attach the log to a bug report. |
| Stale diagnostics after editing `.rsigma-lint.yml`. | Close and reopen the buffer. The server caches config per document. |

## IR documents

{{ added "unreleased" }}

`rsigma-lsp` also serves [IR documents](../guide/ir-documents.md): `.json` files whose content declares `"format": "rsigma-ir"`. The Neovim examples above attach to `json` buffers for that reason; the server ignores JSON that is not an IR document. In Helix, Zed, Emacs, and Sublime Text, add the JSON language (or `source.json` selector) next to YAML the same way. For a document the server publishes decode errors at their JSON line and column, puts lint and compile findings on the rule or correlation they belong to, formats the whole document as canonical JSON (a range request formats the whole document too, because key order is global), and offers one `Apply safe lint fixes to this document` code action when a safe fix exists. It returns no completion or hover for documents; point the document's `$schema` at the committed schema and let the editor's JSON language server complete and validate it.

## See also

- [`rsigma-lsp` README](https://github.com/timescale/rsigma/blob/main/crates/rsigma-lsp/README.md) for the full protocol-level capability list (sync mode, debounce, completion contexts, hover sources, document-symbol shape).
- [Lint Rules reference](../reference/lint-rules.md) for the catalog of {{ rsigma.lint.rules }} lint rules and which ones have safe auto-fixes.
- [VS Code and Cursor](vscode.md) for the equivalent setup with the wrapping extension.
- [IR Documents](../guide/ir-documents.md) for the JSON format the server also diagnoses and formats. {{ added "unreleased" }}
