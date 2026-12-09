// The sandbox's TLS material: a CA, a server certificate for every name the
// machines answer to, and a client certificate, generated with openssl into
// docs/sandbox/.tls/ the first time a build or test needs them. The guest
// mounts them read-only at /mnt/tls. They are never committed, and nothing
// outside the sandbox trusts the CA.
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const dir = new URL("../.tls/", import.meta.url).pathname;
export const TLS_FILES = ["ca.pem", "server.crt", "server.key", "client.pem", "client.key"];

const SERVER_NAMES = [
  "DNS:soc",
  "DNS:daemon.internal",
  "DNS:rsigma.internal",
  "DNS:localhost",
  "DNS:endpoint",
  "DNS:nats.internal",
  "DNS:nats.example.com",
  "IP:127.0.0.1",
  "IP:10.0.0.10",
  "IP:10.0.0.20",
];

function generate() {
  mkdirSync(dir, { recursive: true });
  const openssl = (...args) => execFileSync("openssl", args, { cwd: dir, stdio: ["ignore", "ignore", "pipe"] });
  const key = (name) => openssl("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", name);
  const sign = (name, cn, ext) => {
    openssl("req", "-new", "-key", `${name}.key`, "-subj", `/CN=${cn}`, "-out", `${name}.csr`);
    writeFileSync(join(dir, `${name}.ext`), ext);
    openssl("x509", "-req", "-in", `${name}.csr`, "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-days", "3650", "-sha256", "-extfile", `${name}.ext`, "-out", `${name}.crt`);
  };
  key("ca.key");
  openssl("req", "-x509", "-new", "-key", "ca.key", "-sha256", "-days", "3650", "-subj", "/CN=RSigma sandbox CA", "-out", "ca.pem");
  key("server.key");
  sign("server", "soc", `subjectAltName=${SERVER_NAMES.join(",")}\nextendedKeyUsage=serverAuth\nkeyUsage=digitalSignature\n`);
  key("client.key");
  sign("client", "rsigma-client", "extendedKeyUsage=clientAuth\nkeyUsage=digitalSignature\n");
  writeFileSync(join(dir, "client.pem"), readFileSync(join(dir, "client.crt")));
  for (const leftover of ["ca.key", "ca.srl", "server.csr", "server.ext", "client.csr", "client.ext", "client.crt"]) rmSync(join(dir, leftover), { force: true });
}

/** File name to PEM text, generating the files on first use. */
export function sandboxTls() {
  if (!TLS_FILES.every((f) => existsSync(join(dir, f)))) generate();
  return Object.fromEntries(TLS_FILES.map((f) => [f, readFileSync(join(dir, f), "utf8")]));
}
