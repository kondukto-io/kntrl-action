const assert = require("node:assert/strict");
const { test } = require("node:test");
const fs = require("node:fs");
const core = require("@actions/core");
const tc = require("@actions/tool-cache");
const YAML = require("yaml");
const { getInputs } = require("../build/lib/inputs");
const { buildRulesObject } = require("../build/lib/rules");
const { installKntrl } = require("../build/lib/install");

function policy(t, overrides = {}) {
  const metadata = YAML.parse(fs.readFileSync("action.yml", "utf8"));
  t.mock.method(core, "getInput", (name) => overrides[name] ?? metadata.inputs[name]?.default ?? "");
  return YAML.parse(YAML.stringify(buildRulesObject(getInputs())));
}

test("default action emits explicit runner DNS and IPv6 public resolvers", (t) => {
  const config = policy(t);
  assert.deepEqual(new Set(config.rules.dns.allowed_servers), new Set([
    "168.63.129.16", "127.0.0.53",
    "8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1",
    "2606:4700:4700::1111", "2606:4700:4700::1001",
    "2001:4860:4860::8888", "2001:4860:4860::8844",
  ]));
  assert.ok(!config.rules.network.allowed_ips.includes("168.63.129.16"));
  assert.ok(!config.rules.network.allowed_ips.includes("127.0.0.53"));
});

test("disabling default DNS emits [] instead of triggering agent fallback", (t) => {
  const config = policy(t, { enable_default_dns_rules: "false" });
  assert.deepEqual(config.rules.dns, { allowed_servers: [] });
});

test("custom resolvers append, trim and deduplicate", (t) => {
  const config = policy(t, { allowed_dns_servers: " 10.20.0.53, fd00::53,1.1.1.1,10.20.0.53, " });
  const servers = config.rules.dns.allowed_servers;
  assert.ok(servers.includes("168.63.129.16"));
  assert.ok(servers.includes("10.20.0.53"));
  assert.ok(servers.includes("fd00::53"));
  assert.equal(servers.length, new Set(servers).size);
});

test("disabling defaults replaces the entire DNS list with custom resolvers", (t) => {
  const config = policy(t, {
    enable_default_dns_rules: "false",
    allowed_dns_servers: "127.0.0.53,168.63.129.16",
  });
  assert.deepEqual(config.rules.dns.allowed_servers, ["127.0.0.53", "168.63.129.16"]);
});

for (const address of ["resolver.example", "10.0.0.0/8", "1.1.1.1:53", "999.1.1.1"]) {
  test(`invalid DNS endpoint is rejected before daemon startup: ${address}`, (t) => {
    assert.throws(() => policy(t, { allowed_dns_servers: address }), /Invalid allowed_dns_servers/);
  });
}

for (const [arch, asset] of [["x64", "kntrl.amd64"], ["arm64", "kntrl_arm64.arm64"]]) {
  test(`installer requests the actual ${arch} release asset`, async (t) => {
    const descriptor = Object.getOwnPropertyDescriptor(process, "arch");
    Object.defineProperty(process, "arch", { value: arch, configurable: true });
    t.after(() => Object.defineProperty(process, "arch", descriptor));
    t.mock.method(core, "startGroup", () => {});
    t.mock.method(core, "info", () => {});
    t.mock.method(tc, "find", () => "");
    const stopBeforeDownload = new Error("URL captured; no network or installation");
    let requested;
    t.mock.method(tc, "downloadTool", async (url) => {
      requested = url;
      throw stopBeforeDownload;
    });
    await assert.rejects(installKntrl("v0.2.2"), (err) => err === stopBeforeDownload);
    assert.equal(requested, `https://github.com/kondukto-io/kntrl/releases/download/v0.2.2/${asset}`);
  });
}
