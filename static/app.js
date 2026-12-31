"use strict";
const $ = (id) => document.getElementById(id);
const fmtDate = (ts) => ts ? new Date(ts * 1000).toLocaleString("en-GB", {dateStyle: "medium", timeStyle: "short", timeZone: "UTC"}) + " UTC" : "-";
const fmtHours = (h) => h < 48 ? `${h.toFixed(1)} hours` : `${(h / 24).toFixed(1)} days`;
const STATE_TEXT = {
  present: ["Still here", "The owner has answered. Nothing is armed."],
  watch: ["Watching", "A check-in is overdue. Still Valid is paying attention."],
  cooling_off: ["Cooling off", "A tier is armed. One check-in cancels it as a false alarm."],
  released: ["Packet opened", "Silence outlasted every safeguard. A tier has released."],
};

async function api(path, opts) {
  const r = await fetch(path, opts);
  const data = await r.json().catch(() => ({}));
  if (!r.ok && !data.error) data.error = `request failed (${r.status})`;
  return data;
}

async function loadState() {
  const st = await api("/api/state");
  if (st.error) { $("stateWord").textContent = "Unreachable"; $("stateSub").textContent = st.error; return; }
  $("modeBadge").textContent = st.mode === "demo" ? "public demo · synthetic" : "private worker";
  $("syntheticNote").hidden = st.mode !== "demo";
  const needsPhrase = st.checkin_requires_phrase === true;
  $("phrase").hidden = !needsPhrase;
  $("phrase").required = needsPhrase;
  $("phraseLabel").hidden = !needsPhrase;
  $("checkinBtn").textContent = needsPhrase ? "Prove presence" : "Prove presence (synthetic)";
  const [word, sub] = STATE_TEXT[st.state] || [st.state, ""];
  $("stateWord").textContent = word;
  $("stateSub").textContent = sub;
  $("lastCheckin").textContent = fmtDate(st.last_checkin_at);
  $("silence").textContent = fmtHours(st.silence_hours);
  $("seq").textContent = String(st.checkin_seq);
  $("rootHash").textContent = st.manifest_root.slice(0, 16) + "…";
  $("pulseLine").style.stroke = st.state === "present" ? "var(--proven)" : "var(--seal)";
  $("manifestProof").textContent = st.manifest_valid
    ? `chain valid · root ${st.manifest_root.slice(0, 24)}…` : "CHAIN BROKEN";
  $("auditProof").textContent = st.audit_valid ? "audit chain valid" : "AUDIT CHAIN BROKEN";
  $("tiers").innerHTML = st.tiers.map((t) => `
    <article class="tier ${t.status}">
      <span class="tier-num">${t.tier_index + 1}</span><div class="tier-head"><h3>${t.name}</h3>
        <span class="badge ${t.status}">${t.status.replace("_", " ")}</span></div>
      <p>Arms after <strong>${fmtHours(t.silence_hours)}</strong> of silence, then waits
         <strong>${fmtHours(t.cooling_off_hours)}</strong> of cooling-off before release
         to ${t.recipient}.</p>
      ${t.status === "pending" ? `<p>Armed ${fmtDate(t.armed_at)} · releases ${fmtDate(t.release_at)} unless the owner answers.</p>` : ""}
      ${t.status === "released" ? `<p>Released ${fmtDate(t.released_at)}.</p>` : ""}
      <ul>${t.items.map((i) => `<li>${i.title}${i.body ? `. ${i.body}` : " · sealed"}</li>`).join("")}</ul>
    </article>`).join("");
  $("auditList").innerHTML = (st.audit || []).slice().reverse().map((e) =>
    `<li><span class="mono">${fmtDate(e.at)}</span> · ${e.kind.replaceAll("_", " ")}
     <span class="mono">${e.hash.slice(0, 12)}…</span></li>`).join("");
}

$("checkinForm").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const btn = $("checkinBtn"), msg = $("checkinMsg");
  btn.disabled = true; msg.className = "hint"; msg.textContent = "Proving presence…";
  try {
    const { nonce } = await api("/api/challenge");
    const res = await api("/api/checkin", {
      method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({nonce, phrase: $("phrase").hidden ? "" : $("phrase").value, client_at: Date.now() / 1000}),
    });
    if (res.ok) {
      msg.className = "hint success";
      msg.textContent = res.cancelled_tiers.length
        ? `Welcome back. False alarm cancelled for tier ${res.cancelled_tiers.map((i) => i + 1).join(", ")}. proof ${res.proof.slice(0, 12)}…`
        : `Presence proven. Check-in #${res.seq}, proof ${res.proof.slice(0, 12)}…`;
      $("phrase").value = "";
      const seal = $("waxSeal");
      if (seal) { seal.classList.add("pressed"); setTimeout(() => seal.classList.remove("pressed"), 650); }
    } else {
      msg.className = "hint error"; msg.textContent = res.error || "Check-in refused.";
    }
  } catch (e) {
    msg.className = "hint error"; msg.textContent = `Network error: ${e.message}`;
  } finally { btn.disabled = false; loadState(); }
});

let simData = null, simDay = 7;
const simCache = {};
async function fetchSim(scenario) {
  if (simCache[scenario]) return simCache[scenario];
  const body = JSON.stringify({
    days: scenario === "returns" ? [1, 3, 3.5, 7, 30, 34] : [1, 3, 7, 30, 34],
    checkin_days: scenario === "returns" ? [3.5] : []});
  let lastError = null;
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), 8000);
      const r = await fetch("/api/simulate", {
        method: "POST", headers: {"Content-Type": "application/json"},
        body, signal: ctrl.signal});
      clearTimeout(timer);
      const data = await r.json();
      if (!r.ok || !data.snapshots) throw new Error(data.error || `request failed (${r.status})`);
      simCache[scenario] = data;
      return data;
    } catch (e) { lastError = e; }
  }
  throw lastError;
}
async function loadSim(scenario) {
  if (scenario === "returns") simDay = 3.5;
  // Cached scenarios render instantly. While the first fetch runs, the
  // previous rehearsal stays on screen instead of a blank spinner, so a
  // cold Sprite can never leave the recording staring at a placeholder.
  if (!simCache[scenario] && !simData) {
    $("simView").innerHTML = '<p class="empty">Running the real state machine on a synthetic clock…</p>';
  }
  try {
    simData = await fetchSim(scenario);
  } catch (e) {
    $("simView").innerHTML = `<p class="empty">Rehearsal could not load (${e.message}). Tap the scenario again to retry.</p>`;
    return;
  }
  $("simDays").innerHTML = simData.snapshots.map((s) =>
    `<button class="day-btn ${s.day === simDay ? "active" : ""}" data-day="${s.day}">Day ${s.day}</button>`).join("");
  document.querySelectorAll(".day-btn").forEach((b) =>
    b.addEventListener("click", () => { simDay = Number(b.dataset.day); renderSim(); }));
  const label = {tier_armed: "arms (cooling-off starts)", tier_released: "RELEASES",
                 checkin: "owner answers", last_checkin: "last check-in"};
  $("simTimeline").innerHTML = simData.timeline.map((e) =>
    `<li><span class="day">DAY ${e.day}</span>${e.tier ? `<strong>${e.tier}</strong> ` : ""}${label[e.kind] || e.kind}
     ${e.note ? `- ${e.note}` : ""}${e.cancelled_tiers?.length ? ` Cancelled tier ${e.cancelled_tiers.map((i) => i + 1).join(", ")}.` : ""}</li>`).join("");
  renderSim();
}
function renderSim() {
  document.querySelectorAll(".day-btn").forEach((b) =>
    b.classList.toggle("active", Number(b.dataset.day) === simDay));
  const s = simData.snapshots.find((x) => x.day === simDay);
  const [word] = STATE_TEXT[s.state] || [s.state];
  const m = s.return_moment;
  const moment = m ? `<div class="return-moment" role="status">
      <p class="moment-kicker">Day 3.5 · ${fmtDate(m.at)}</p>
      <h3>The owner answers. False alarm cancelled.</h3>
      <ol>
        <li><strong>Escalation already armed:</strong> ${m.armed_tiers.map((t) => `${t.name} armed ${fmtDate(Date.parse(t.armed_at_iso) / 1000)}`).join("; ") || "none"}</li>
        <li><strong>Cooling-off was running:</strong> ${m.armed_tiers.map((t) => `${t.cooling_off_remaining_hours} hours left before release to ${t.recipient}`).join("; ")}</li>
        <li><strong>Owner checks in:</strong> pending tier ${m.cancelled_tiers.map((i) => i + 1).join(", ")} cancelled with proof ${m.proof ? m.proof.slice(0, 12) + "…" : ""}</li>
        <li><strong>Packet never opened:</strong> ${m.packet_opened ? "opened" : "still sealed. Nothing was released."}</li>
      </ol></div>` : "";
  $("simView").innerHTML = `<p class="big">Day ${s.day}: ${word}</p>
    <p class="hint">${fmtDate(s.at)} · ${fmtHours(s.silence_hours)} of silence. Synthetic rehearsal. Nothing leaves this Sprite.</p>
    ${moment}
    ${s.tiers.map((t) => `<div class="sim-tier"><span>${t.name} → ${t.recipient}</span>
      <span class="badge ${t.status}">${t.status === "pending" ? "pending, cooling-off" : t.status}</span></div>`).join("")}`;
}
document.querySelectorAll(".sim-btn").forEach((b) =>
  b.addEventListener("click", () => {
    document.querySelectorAll(".sim-btn").forEach((x) => x.classList.toggle("active", x === b));
    loadSim(b.dataset.sim);
  }));

$("tamperBtn").addEventListener("click", async () => {
  const res = await api("/api/tamper-demo", {method: "POST",
    headers: {"Content-Type": "application/json"}, body: "{}"});
  $("tamperMsg").className = "hint " + (res.tampered_manifest_valid ? "error" : "success");
  $("tamperMsg").textContent = res.error || (res.tampered_manifest_valid
    ? "Tampering went undetected. this should never happen."
    : `Tampered copy rejected by the chain. Real manifest still valid: ${res.real_manifest_valid}.`);
});

/* Recipient-door rehearsal: synthetic packet, synthetic clock, no Box.
   The gates are real (release first, then the code, then decrypt);
   the packet and the code are labeled synthetic on screen. */
const REHEARSAL_CODES = ["first-call-demo", "sealed-packet-demo", "full-packet-demo"];
$("retrieveTier").addEventListener("change", () => {
  $("retrieveCodeHint").textContent = REHEARSAL_CODES[Number($("retrieveTier").value)];
});
$("retrieveForm").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const btn = $("retrieveBtn"), out = $("retrieveResult");
  btn.disabled = true;
  out.innerHTML = '<p class="hint">Checking the door…</p>';
  try {
    const res = await api("/api/rehearse-retrieve", {
      method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({
        tier_index: Number($("retrieveTier").value),
        day: Number($("retrieveDay").value),
        recipient_code: $("retrieveCode").value.trim(),
      }),
    });
    if (res.ok) {
      out.innerHTML = `<div class="packet-open">
        <p class="moment-kicker">Released · decrypted in this rehearsal</p>
        <h4>${res.packet.tier}, for ${res.packet.recipient}</h4>
        ${res.packet.items.map((i) => `<div class="packet-item">
          <strong>${i.title}</strong><p>${i.body}</p></div>`).join("")}
        <p class="hint">${res.note} Ciphertext SHA-256 ${res.ciphertext_sha256.slice(0, 16)}…</p>
      </div>`;
    } else {
      out.innerHTML = `<p class="hint error">${res.error || "Refused."}</p>
        <p class="hint">Rehearsal only. Source: ${res.source || "synthetic rehearsal"}.</p>`;
    }
  } catch (e) {
    out.innerHTML = `<p class="hint error">Network error: ${e.message}</p>`;
    out.scrollIntoView({behavior: "smooth", block: "nearest"});
  } finally { btn.disabled = false; }
});

loadState();
loadSim("silent");
// Warm the returns scenario in the background so its first click is instant.
fetchSim("returns").catch(() => {});

const revealIO = new IntersectionObserver((entries) => {
  entries.forEach((e) => { if (e.isIntersecting) { e.target.classList.add("in"); revealIO.unobserve(e.target); } });
}, {threshold: 0.12});
document.querySelectorAll(".reveal").forEach((el) => revealIO.observe(el));

/* Views. Home stays short; the rest live behind the dock. */
const VIEWS = ["home", "ladder", "rehearse", "proof", "audit"];
function showView(name) {
  if (!VIEWS.includes(name)) name = "home";
  document.querySelectorAll("section[data-view]").forEach((s) => {
    const on = s.dataset.view === name;
    s.hidden = !on;
    if (on) { s.classList.remove("view-enter"); void s.offsetWidth; s.classList.add("view-enter");
      s.querySelectorAll(".reveal").forEach((el) => el.classList.add("in")); }
  });
  document.querySelectorAll("[data-nav]").forEach((a) => {
    const on = a.dataset.nav === name;
    a.classList.toggle("active", on);
    if (on) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
  });
  window.scrollTo(0, 0);
  requestAnimationFrame(() => window.scrollTo(0, 0));
}
function route() {
  const h = location.hash.replace("#", "");
  if (h === "presence" || h === "top" || h === "") { showView("home");
    if (h === "presence") $("presence").scrollIntoView({behavior: "smooth"}); return; }
  showView(h);
}
if ("scrollRestoration" in history) history.scrollRestoration = "manual";
window.addEventListener("hashchange", route);
route();

/* Excellence pass micro-interactions: the letter leans a breath toward
   the pointer, light follows. Desktop pointers only, reduced motion
   and touch are left completely still. */
(() => {
  const fine = window.matchMedia("(hover: hover) and (pointer: fine)");
  const calm = window.matchMedia("(prefers-reduced-motion: reduce)");
  const letter = document.querySelector(".letter");
  if (!letter || !fine.matches || calm.matches) return;
  let raf = 0;
  letter.addEventListener("pointermove", (e) => {
    const r = letter.getBoundingClientRect();
    const x = (e.clientX - r.left) / r.width - 0.5;
    const y = (e.clientY - r.top) / r.height - 0.5;
    cancelAnimationFrame(raf);
    raf = requestAnimationFrame(() => {
      letter.style.transform =
        `rotate(-.7deg) perspective(1100px) rotateY(${x * 3.2}deg) rotateX(${-y * 2.6}deg) translateY(-3px)`;
    });
  });
  letter.addEventListener("pointerleave", () => {
    cancelAnimationFrame(raf);
    letter.style.transform = "";
  });
})();
