"use strict";
const $ = (id) => document.getElementById(id);

function say(text, bad = false) {
  $("message").textContent = text;
  $("message").classList.toggle("bad", bad);
}

async function api(path, options = {}) {
  const reply = await fetch("/api" + path, { ...options, headers: { "X-Vault": "1", ...options.headers } });
  if (!reply.ok) {
    const body = await reply.json().catch(() => ({}));
    if (reply.status === 401 && path !== "/me" && path !== "/login") showSignIn();
    throw new Error(typeof body.detail === "string" ? body.detail : "That didn't work.");
  }
  return reply;
}
const post = (path, body) =>
  api(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });

// Run something, show any error, and stop double clicks while it runs.
async function attempt(button, action) {
  if (button) button.disabled = true;
  try { await action(); } catch (error) { say(error.message, true); } finally { if (button) button.disabled = false; }
}

function showSignIn() {
  $("sign-in").hidden = false; $("vault").hidden = true; $("who").hidden = true;
}

async function showVault(me) {
  $("sign-in").hidden = true; $("vault").hidden = false; $("who").hidden = false;
  $("user").textContent = me.user; $("user").dataset.name = me.user;
  $("fingerprint").textContent = me.fingerprint; $("password").value = "";
  await refresh();
}

function button(label, spoken, action) {
  const b = document.createElement("button");
  b.className = "quiet"; b.textContent = label; b.setAttribute("aria-label", spoken);
  b.addEventListener("click", () => attempt(b, action));
  return b;
}

async function refresh() {
  const files = await (await api("/files")).json();
  const me = $("user").dataset.name;
  $("empty").hidden = files.length > 0;
  $("rows").replaceChildren(...files.map((f) => {
    const row = document.createElement("tr");
    const cell = (content) => { const td = document.createElement("td"); td.append(content); row.append(td); };
    cell(f.ok ? f.name : `Refused: ${f.why}`);
    cell(f.owner === me ? "You" : f.owner);
    cell(f.readers.map((r) => (r === me ? "you" : r)).join(", "));
    const actions = document.createElement("div"); actions.className = "row";
    if (f.ok) actions.append(button("Open", `Open ${f.name}`, () => download(f)));
    if (f.ok && f.owner === me) {
      actions.append(button("Share", `Share ${f.name}`, () => share(f)));
      if (f.readers.length > 1) actions.append(button("Remove reader", `Remove a reader from ${f.name}`, () => revoke(f)));
      actions.append(button("Delete", `Delete ${f.name}`, () => remove(f)));
    }
    cell(actions);
    return row;
  }));
}

async function download(f) {
  const link = document.createElement("a");
  link.href = URL.createObjectURL(await (await api(`/files/${f.id}`)).blob());
  link.download = f.name; link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  say(`Unlocked ${f.name}. The signature matched.`);
}
async function share(f) {
  const reader = prompt(`Who should be able to open ${f.name}?`);
  if (!reader) return;
  const { fingerprint } = await (await post(`/files/${f.id}/share`, { reader })).json();
  await refresh(); say(`Shared with ${reader}. Their key fingerprint is ${fingerprint}.`);
}
async function revoke(f) {
  const me = $("user").dataset.name, others = f.readers.filter((r) => r !== me);
  const reader = others.length === 1 ? others[0] : prompt(`Remove who? ${others.join(", ")}`);
  if (!reader) return;
  await post(`/files/${f.id}/revoke`, { reader });
  await refresh(); say(`${reader} can't open ${f.name} any more. It was locked again with a new key.`);
}
async function remove(f) {
  if (!confirm(`Delete ${f.name} for everyone?`)) return;
  await api(`/files/${f.id}`, { method: "DELETE" });
  await refresh(); say(`Deleted ${f.name}.`);
}

function showLab(r) {
  const percent = (x) => `${Math.round(x * 100)}%`;
  $("toy").textContent = `Shor's algorithm found ${r.n} = ${r.p} × ${r.q} using ${r.qubits} simulated qubits, and the locked file opened: “${r.opened}” ` +
    `${percent(r.success_rate)} of runs gave the answer. Random numbers would give ${percent(r.guessing_rate)}.`;
  const svg = $("chart"), width = 800, height = 180, base = 158, top = Math.max(...r.counts.map(([, c]) => c));
  svg.setAttribute("viewBox", `0 0 ${width} ${height}`);
  const make = (tag, attrs, text = "") => {
    const el = document.createElementNS("http://www.w3.org/2000/svg", tag);
    for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
    el.textContent = text; return el;
  };
  svg.replaceChildren(
    ...r.counts.map(([m, c]) => {
      const h = (c / top) * (base - 10);
      const bar = make("rect", { x: (m / r.outcomes) * (width - 6), y: base - h, width: 5, height: h });
      bar.append(make("title", {}, `${m}: ${c} of ${r.shots} runs`)); return bar;
    }),
    make("text", { x: 0, y: 175 }, "0"),
    make("text", { x: width, y: 175, "text-anchor": "end" }, String(r.outcomes - 1)),
  );
  const rows = [["Old style, RSA-2048", r.old], ["This vault, X25519 + ML-KEM-768", r.new], ["This vault, if the attacker had the ML-KEM key too", r.control]];
  $("compare").replaceChildren(...rows.map(([label, [opened, total]]) => {
    const row = document.createElement("tr");
    for (const text of [label, `${opened} of ${total}`]) { const td = document.createElement("td"); td.textContent = text; row.append(td); }
    return row;
  }));
  $("lab-result").hidden = false;
}

function tab(name) {
  for (const t of ["files", "lab"]) {
    $(`${t}-view`).hidden = t !== name;
    if (t === name) $(`tab-${t}`).setAttribute("aria-current", "page"); else $(`tab-${t}`).removeAttribute("aria-current");
  }
  say("");
}

$("tab-files").addEventListener("click", () => tab("files"));
$("tab-lab").addEventListener("click", () => tab("lab"));
const enter = (path) => async () => {
  await showVault(await (await post(path, { name: $("name").value, password: $("password").value })).json()); say("");
};
$("sign-in").addEventListener("submit", (e) => { e.preventDefault(); attempt(e.submitter, enter("/login")); });
$("signup").addEventListener("click", (e) => { if ($("sign-in").reportValidity()) attempt(e.target, enter("/signup")); });
$("logout").addEventListener("click", (e) => attempt(e.target, async () => { await api("/logout", { method: "POST" }); showSignIn(); say("Signed out."); }));
$("file").addEventListener("change", (e) => attempt(null, async () => {
  const [file] = e.target.files; if (!file) return;
  const form = new FormData(); form.append("file", file);
  await api("/files", { method: "POST", body: form }); e.target.value = "";
  await refresh(); say(`Locked and saved ${file.name}.`);
}));
$("run").addEventListener("click", (e) => attempt(e.target, async () => {
  say("Running the attack..."); showLab(await (await api(`/lab/${$("n").value}`, { method: "POST" })).json()); say("");
}));

api("/me").then((r) => r.json()).then(showVault).catch(showSignIn);
