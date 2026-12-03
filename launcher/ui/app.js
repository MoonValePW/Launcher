"use strict";

const tauri = window.__TAURI__;
const invoke = tauri.core.invoke;
const listen = tauri.event.listen;
const appWindow = tauri.window.getCurrentWindow();

const $ = (id) => document.getElementById(id);

const ui = {
  play: $("play"),
  title: $("status-title"),
  sub: $("status-sub"),
  bar: $("bar"),
  fill: $("bar-fill"),
  barText: $("bar-text"),
  channel: $("channel"),
  autoUpdate: $("auto-update"),
  installed: $("installed-build"),
  launcherVersion: $("launcher-version"),
  repair: $("repair"),
  openFolder: $("open-folder"),
  headline: $("headline"),
  newsItems: $("news-items"),
  newsEmpty: $("news-empty"),
  refresh: document.querySelector(".refresh"),
};

let status = null;
let mode = "none";
let working = false;
let speed = { bytes: 0, time: 0, rate: 0 };

function mb(bytes) {
  return (bytes / 1048576).toFixed(1);
}

function errorText(error) {
  return typeof error === "string" ? error : (error && error.message) || String(error);
}

function setStatus(title, sub, options = {}) {
  ui.title.textContent = title;
  ui.title.classList.toggle("error", Boolean(options.error));
  ui.sub.textContent = sub || "";
  ui.bar.classList.toggle("hidden", !options.bar);
  ui.refresh.classList.toggle("spin", Boolean(options.spin));
}

function setButton(label, nextMode, enabled) {
  ui.play.textContent = label;
  mode = nextMode;
  ui.play.disabled = !enabled;
}

function setWorking(value) {
  working = value;
  for (const button of [ui.repair, ui.channel, ui.autoUpdate]) {
    button.disabled = value;
  }
}

function renderSettings() {
  if (!status) return;
  ui.channel.value = status.channel;
  $("channel-row").classList.toggle("hidden", !status.tester);
  ui.autoUpdate.checked = status.auto_update;
  ui.installed.textContent = status.installed
    ? `${status.installed.version}${status.installed.label ? " · " + status.installed.label : ""}`
    : "None";
  ui.launcherVersion.textContent = status.launcher_version;
  ui.repair.disabled = working || !status.installed;
}

function showReady() {
  const build = status.installed ? `Build ${status.installed.version}` : "";
  setStatus("Up to date", `${build} is installed and verified.`);
  setButton("PLAY", "play", true);
}

async function refreshStatus() {
  status = await invoke("status");
  renderSettings();
  return status;
}

async function sync() {
  if (working) return;
  setStatus("Checking for updates…", "", { spin: true });
  setButton("PLAY", "none", false);
  try {
    await refreshStatus();
  } catch (error) {
    setStatus("Launcher error", errorText(error), { error: true });
    setButton("RETRY", "retry", true);
    return;
  }
  if (status.running) {
    setStatus("Game is running", "Have fun!");
    setButton("PLAYING", "none", false);
    return;
  }
  if (!status.keys_configured) {
    setStatus("Updates are not set up", "This launcher build has no update signing key.", { error: true });
    setButton("PLAY", "play", status.ready);
    return;
  }
  let remote;
  try {
    remote = await invoke("check");
  } catch (error) {
    if (status.ready) {
      setStatus("Ready to play", `Couldn't check for updates: ${errorText(error)}`);
      setButton("PLAY", "play", true);
    } else {
      setStatus("Couldn't reach the update server", errorText(error), { error: true });
      setButton("RETRY", "retry", true);
    }
    return;
  }
  if (!remote.needs_update && status.ready) {
    showReady();
    return;
  }
  if (!remote.needs_update && !status.ready) {
    setStatus("Some game files are missing", "Repair downloads only what is missing.", { error: true });
    setButton("REPAIR", "repair", true);
    return;
  }
  const what = status.installed ? "UPDATE" : "INSTALL";
  const label = remote.label ? ` · ${remote.label}` : "";
  setStatus(`Build ${remote.version} is available${label}`, `${mb(remote.size)} MB game size. Only changed files are downloaded.`);
  setButton(what, "update", true);
  if (status.auto_update) {
    runUpdate(false);
  }
}

async function runUpdate(repair) {
  if (working) return;
  setWorking(true);
  speed = { bytes: 0, time: performance.now(), rate: 0 };
  setStatus(repair ? "Checking game files…" : "Preparing update…", "", { bar: true, spin: true });
  ui.fill.style.width = "0%";
  ui.barText.textContent = "";
  setButton("UPDATING", "none", false);
  try {
    status = await invoke("update", { repair });
    renderSettings();
    setWorking(false);
    showReady();
  } catch (error) {
    setWorking(false);
    setStatus("Update failed", errorText(error), { error: true });
    setButton("RETRY", "retry", true);
    renderSettings();
  }
}

function onProgress(progress) {
  const total = Math.max(progress.total_bytes, 1);
  const percent = Math.min(100, Math.floor((progress.done_bytes / total) * 100));
  ui.fill.style.width = `${percent}%`;
  const now = performance.now();
  if (now - speed.time > 1000) {
    const rate = (progress.done_bytes - speed.bytes) / ((now - speed.time) / 1000);
    speed = { bytes: progress.done_bytes, time: now, rate: speed.rate ? speed.rate * 0.6 + rate * 0.4 : rate };
  }
  const files = `${progress.files_done} of ${progress.files_total} files`;
  if (progress.phase === "checking") {
    ui.title.textContent = "Checking game files…";
    ui.barText.textContent = `${percent}%`;
    ui.sub.textContent = files;
  } else if (progress.phase === "downloading") {
    ui.title.textContent = `Updating to build ${progress.version}`;
    ui.barText.textContent = `${percent}% · ${mb(progress.done_bytes)} / ${mb(progress.total_bytes)} MB`;
    const left = speed.rate > 0 ? Math.ceil((progress.total_bytes - progress.done_bytes) / speed.rate) : 0;
    const eta = left > 0 ? ` · about ${left >= 90 ? Math.ceil(left / 60) + " min" : left + "s"} left` : "";
    ui.sub.textContent = `✔ Signed update · ✔ HTTPS · ${files}${eta}`;
  } else if (progress.phase === "installing") {
    ui.title.textContent = "Installing…";
    ui.barText.textContent = "100%";
    ui.sub.textContent = "Every file passed its integrity check.";
  }
}

async function play() {
  setButton("STARTING", "none", false);
  try {
    await invoke("play");
    setStatus("Game is running", "Have fun!");
    setButton("PLAYING", "none", false);
  } catch (error) {
    setStatus("Couldn't start the game", errorText(error), { error: true });
    setButton("RETRY", "retry", true);
  }
}

async function onButton() {
  if (mode === "play") return play();
  if (mode === "update") return runUpdate(false);
  if (mode === "repair") return runUpdate(true);
  if (mode === "retry") return sync();
}

function renderNews(news) {
  ui.newsItems.replaceChildren();
  ui.headline.textContent = news.headline || "";
  for (const item of news.items) {
    const row = document.createElement("div");
    row.className = "item";
    const tag = document.createElement("span");
    const kind = item.tag.toLowerCase();
    tag.className = `tag ${["new", "event", "fix"].includes(kind) ? kind : ""}`;
    tag.textContent = item.tag;
    const body = document.createElement("div");
    const title = document.createElement("b");
    title.textContent = item.title;
    body.append(title, document.createTextNode(item.body));
    row.append(tag, body);
    ui.newsItems.append(row);
  }
  ui.newsEmpty.classList.toggle("hidden", news.items.length > 0);
}

async function loadNews() {
  try {
    renderNews(await invoke("news"));
  } catch (error) {
    ui.newsEmpty.textContent = "News is unavailable right now.";
  }
}

async function loadFont(name, weight, url) {
  try {
    const face = new FontFace(name, `url(${url})`, { weight });
    document.fonts.add(await face.load());
  } catch (error) {
    return;
  }
}

async function applyArt() {
  let art;
  try {
    art = await invoke("art");
  } catch (error) {
    return;
  }
  const valid = (value) => typeof value === "string" && value.startsWith("data:");
  if (valid(art["background.png"])) {
    $("bg").style.backgroundImage = `url("${art["background.png"]}")`;
  }
  if (valid(art["icon.png"])) {
    for (const img of document.querySelectorAll(".art-icon")) img.src = art["icon.png"];
  }
  for (const img of document.querySelectorAll("img[data-art]")) {
    const value = art[img.dataset.art];
    if (valid(value)) img.src = value;
  }
  if (valid(art["button-play.png"])) {
    ui.play.style.backgroundImage = `url("${art["button-play.png"]}")`;
  }
  if (valid(art["bar.png"])) {
    ui.fill.style.backgroundImage = `url("${art["bar.png"]}")`;
  }
  if (valid(art["font.ttf"])) await loadFont("Pixel Legacy UI", "normal", art["font.ttf"]);
  if (valid(art["font-bold.ttf"])) await loadFont("Pixel Legacy UI", "bold", art["font-bold.ttf"]);
}

async function saveSettings() {
  try {
    status = await invoke("save_settings", {
      channel: ui.channel.value,
      autoUpdate: ui.autoUpdate.checked,
    });
    renderSettings();
    await sync();
    loadNews();
  } catch (error) {
    setStatus("Couldn't save settings", errorText(error), { error: true });
    renderSettings();
  }
}

function switchTab(name) {
  for (const tab of document.querySelectorAll(".tab")) {
    tab.classList.toggle("on", tab.dataset.tab === name);
  }
  $("panel-news").classList.toggle("hidden", name !== "news");
  $("panel-settings").classList.toggle("hidden", name !== "settings");
}

async function start() {
  for (const tab of document.querySelectorAll(".tab")) {
    tab.addEventListener("click", () => switchTab(tab.dataset.tab));
  }
  $("minimize").addEventListener("click", () => appWindow.minimize());
  $("close").addEventListener("click", () => appWindow.close());
  ui.play.addEventListener("click", onButton);
  ui.repair.addEventListener("click", () => runUpdate(true));
  ui.openFolder.addEventListener("click", () => invoke("open_folder").catch(() => {}));
  ui.channel.addEventListener("change", saveSettings);
  ui.autoUpdate.addEventListener("change", saveSettings);
  document.addEventListener("contextmenu", (event) => event.preventDefault());

  await listen("progress", (event) => onProgress(event.payload));
  await listen("game-exit", () => sync());
  await listen("launcher-update", (event) => {
    setStatus("Updating the launcher…", `Version ${event.payload} will start in a moment.`, { spin: true });
  });

  applyArt();
  invoke("refresh_art").then((changed) => changed && applyArt()).catch(() => {});
  loadNews();
  await sync();
}

start();
