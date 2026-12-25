/* Free Proxy — front-end (no frameworks).
   Login: password -> PBKDF2 -> AES-256-GCM decrypt data/bundle.enc (gzip) -> render 3 categories.
   Admin: password -> server-side scrypt verify via /api/admin/* on the current tunnel URL. */
(() => {
  "use strict";
  const AAD = "pubproxy-bundle-v1";
  const enc = new TextEncoder();
  const dec = new TextDecoder();
  const $ = (id) => document.getElementById(id);
  const state = { bundle: null, adminPass: null, apiBase: null };

  function b64uToBuf(s) {
    s = s.replace(/-/g, "+").replace(/_/g, "/");
    while (s.length % 4) s += "=";
    const bin = atob(s);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  const fmtBytes = (n) => n < 1024 ? n + " B" : n < 1048576 ? (n / 1024).toFixed(1) + " KB" : (n / 1048576).toFixed(2) + " MB";

  async function fetchWithTimeout(url, ms) {
    const ctrl = new AbortController();
    const t = setTimeout(() => ctrl.abort(), ms);
    try {
      return await fetch(url, { cache: "no-store", signal: ctrl.signal });
    } finally { clearTimeout(t); }
  }

  async function resolveSha() {
    // 依次尝试：GitHub API（最新 main 提交）、同源 version.json、jsDelivr @main version.json
    try {
      const r = await fetchWithTimeout("https://api.github.com/repos/YCHDDZZ/free-proxy/commits/main", 5000);
      if (r.ok) { const j = await r.json(); if (j.sha) return j.sha; }
    } catch (e) { /* ignore */ }
    for (const u of ["version.json", "https://fastly.jsdelivr.net/gh/YCHDDZZ/free-proxy@main/version.json"]) {
      try {
        const r = await fetchWithTimeout(u, 5000);
        if (r.ok) { const j = await r.json(); if (j.sha) return j.sha; }
      } catch (e) { /* ignore */ }
    }
    return "";
  }

  async function fetchBundleEnc() {
    // 首选 jsDelivr 上的 GitHub 仓库镜像（国内通常最快），失败依次回退到 GitHub Pages 主站、raw.githubusercontent。
    const sha = await resolveSha();
    const urls = [];
    if (sha) urls.push(`https://fastly.jsdelivr.net/gh/YCHDDZZ/free-proxy@${sha}/bundle.enc`);
    urls.push("data/bundle.enc");
    urls.push("https://raw.githubusercontent.com/YCHDDZZ/free-proxy/main/data/bundle.enc");
    let lastErr = null;
    for (const url of urls) {
      try {
        const r = await fetchWithTimeout(url, 15000);
        if (r.ok) return await r.json();
        lastErr = new Error("HTTP " + r.status);
      } catch (e) { lastErr = e; }
    }
    throw new Error("NETWORK");
  }

  async function decryptBundle(pw) {
    if (!window.crypto || !window.crypto.subtle) {
      throw new Error("当前页面不是 HTTPS 安全上下文，浏览器不提供 crypto.subtle。请改用 https://free.proxy-ychddzz.abrdns.com/ 访问（不要用 http://）");
    }
    const e = await fetchBundleEnc();
    const salt = b64uToBuf(e.salt), nonce = b64uToBuf(e.nonce), ct = b64uToBuf(e.ct);
    const baseKey = await crypto.subtle.importKey("raw", enc.encode(pw), "PBKDF2", false, ["deriveKey"]);
    const key = await crypto.subtle.deriveKey(
      { name: "PBKDF2", salt, iterations: e.iters, hash: "SHA-256" }, baseKey,
      { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
    const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: nonce, additionalData: enc.encode(AAD) }, key, ct);
    let jsonBytes = new Uint8Array(pt);
    if (e.gzip) {
      const ds = new DecompressionStream("gzip");
      const stream = new Blob([jsonBytes]).stream().pipeThrough(ds);
      const buf = await new Response(stream).arrayBuffer();
      jsonBytes = new Uint8Array(buf);
    }
    return JSON.parse(dec.decode(jsonBytes));
  }

  function saveBlob(name, text, mime) {
    const blob = new Blob([text], { type: mime || "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url; a.download = name; document.body.appendChild(a); a.click();
    setTimeout(() => { URL.revokeObjectURL(url); a.remove(); }, 500);
  }
  function saveB64(name, b64, mime) {
    const bin = atob(b64), buf = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i);
    const url = URL.createObjectURL(new Blob([buf], { type: mime || "application/octet-stream" }));
    const a = document.createElement("a");
    a.href = url; a.download = name; document.body.appendChild(a); a.click();
    setTimeout(() => { URL.revokeObjectURL(url); a.remove(); }, 500);
  }

  function renderCategory(key, cat) {
    $("t-" + key).textContent = cat.title;
    $("n-" + key).textContent = cat.note;
    if (key === "tunnel") {
      const fb = document.getElementById("free-crawled-at");
      if (fb) fb.textContent = state.bundle.free_crawled_at || "-";
    }
    if (key === "free") {
      const fb = document.getElementById("free-crawled-at");
      if (fb) fb.textContent = state.bundle.free_crawled_at || "-";
    }
    // 注意："free" 分类没有 c-free 卡片容器（它用 free-list），这里必须判空，否则后面的列表不会渲染
    const box = $("c-" + key);
    if (box) box.innerHTML = "";
    if (box && (cat.clash_yaml !== undefined || cat.v2ray_txt !== undefined)) {
      const cards = [
        { title: "Clash / mihomo 配置", desc: "导入 Clash Verge / Clash Meta / Mihomo", data: cat.clash_yaml, mime: "text/yaml;charset=utf-8", name: "clash-" + key + ".yaml" },
        { title: "v2rayN 节点连接", desc: "明文链接，可复制或导入 v2rayN", data: cat.v2ray_txt, mime: "text/plain;charset=utf-8", name: "v2rayn-" + key + ".txt" },
      ];
      for (const c of cards) {
        const div = document.createElement("div"); div.className = "card";
        div.innerHTML = `<h3>${c.title}</h3><p>${c.desc}</p>`;
        const btn = document.createElement("button"); btn.className = "dl"; btn.type = "button"; btn.textContent = "下载 " + c.name;
        btn.disabled = !c.data || !c.data.trim() || c.data.trim().startsWith("#");
        btn.onclick = () => saveBlob(c.name, c.data, c.mime);
        div.appendChild(btn); box.appendChild(div);
      }
    }
    if (key === "free") {
      const fl = $("free-list");
      if (!fl) return;
      fl.innerHTML = "";
      for (const f of (cat.files || [])) {
        const li = document.createElement("li");
        const left = document.createElement("div");
        // 直接指向站点上的明文文件（free/<name>），右键可另存；点击也走下载
        const nm = document.createElement("a"); nm.href = f.url || ("free/" + f.name); nm.textContent = f.name; nm.setAttribute("download", f.name);
        const meta = document.createElement("span"); meta.className = "muted"; meta.textContent = " " + fmtBytes(f.size);
        left.appendChild(nm); left.appendChild(meta);
        const right = document.createElement("span"); right.className = "muted"; right.textContent = "下载";
        li.appendChild(left); li.appendChild(right); fl.appendChild(li);
      }
      $("free-meta").textContent = `第三方免费节点 · 更新时间：${state.bundle.free_crawled_at || "尚未更新"} · 失效后请回来重新下载`;
    }
  }

  function showMain(bundle) {
    state.bundle = bundle;
    $("gate").classList.add("hidden");
    $("app").classList.remove("hidden");
    $("admin").classList.add("hidden");
    $("updated-at").textContent = "生成于 " + (bundle.generated_at || "");
    const notice = document.getElementById("site-notice");
    if (notice) notice.textContent = bundle.notice || "";
    for (const k of ["tunnel", "ipv6", "free"]) renderCategory(k, bundle.categories[k]);
  }

  // tabs
  document.querySelectorAll(".tab").forEach(t => t.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach(x => x.classList.remove("active"));
    t.classList.add("active");
    for (const k of ["tunnel", "ipv6", "free"]) $("cat-" + k).classList.toggle("hidden", k !== t.dataset.cat);
  }));

  // login
  $("login-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const pw = $("password").value.trim();
    const msg = $("login-msg"), btn = $("btn-login");
    msg.textContent = ""; btn.disabled = true; btn.textContent = "验证中…";
    const t0 = performance.now();
    try {
      const bundle = await decryptBundle(pw);
      showMain(bundle);
    } catch (e) {
      const name = e && e.name;
      if (name === "OperationError") msg.textContent = "密码错误";
      else if (e && /crypto\.subtle|HTTPS/.test(e.message || "")) msg.textContent = "请使用 https:// 访问本站（当前是 http://，浏览器加密功能不可用）";
      else if (e && e.message === "NETWORK") msg.textContent = "配置下载失败，请检查网络后重试（点“进入”重试）";
      else msg.textContent = "登录失败：" + (e && e.message ? e.message : name);
      $("password").value = "";
    } finally {
      btn.disabled = false; btn.textContent = "进入";
    }
  });
  $("btn-logout").onclick = () => { state.bundle = null; state.adminPass = null; $("app").classList.add("hidden"); $("gate").classList.remove("hidden"); $("password").value = ""; };

  // ---------- admin ----------
  $("btn-admin-open").onclick = () => {
    $("admin-modal").classList.remove("hidden");
    $("admin-msg").textContent = "";
    const saved = window.__FP_ADMIN__ || (state.bundle && state.bundle.admin_url) || "";
    $("admin-url").value = saved;
    $("admin-pass").focus();
  };
  $("btn-admin-cancel").onclick = () => { $("admin-modal").classList.add("hidden"); $("admin-msg").textContent = ""; $("admin-pass").value = ""; };
  $("admin-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const pw = $("admin-pass").value.trim(), msg = $("admin-msg");
    msg.textContent = "验证中…";
    try {
      // 管理端 API 走独立的管理员隧道（不随客户端临时隧道重建而改变）
      let base = $("admin-url").value.trim().replace(/\/+$/, "");
      if (base && !/^https:\/\//.test(base) && !/^http:\/\//.test(base)) base = "https://" + base;
      if (!base) base = (state.bundle && state.bundle.admin_url) || "";
      if (!base) throw new Error("没有管理员隧道地址：请刷新页面获取最新配置，或在地址框填入管理端地址");
      state.apiBase = base;
      let v;
      try {
        v = await fetch(state.apiBase + "/api/admin/ping", { method: "POST", headers: { "X-Admin-Pass": pw } });
      } catch (netErr) {
        throw new Error("无法连接代理核心（隧道可能刚重建或网络不通）；请刷新页面稍后再试");
      }
      if (v.status === 401) throw new Error("管理员密码错误");
      if (!v.ok) throw new Error("服务返回 " + v.status);
      state.adminPass = pw;
      try { localStorage.setItem("fp_admin_base", base); window.__FP_ADMIN__ = base; } catch (e) {}
      $("admin-modal").classList.add("hidden");
      $("app").classList.add("hidden");
      $("admin").classList.remove("hidden");
      msg.textContent = ""; $("admin-pass").value = "";
      refreshStatus();
    } catch (e) {
      msg.textContent = e.message || "验证失败";
    }
  });
  $("btn-admin-back").onclick = () => { $("admin").classList.add("hidden"); $("app").classList.remove("hidden"); };

  async function adminPost(action) {
    const msg = $("admin-action-msg");
    try {
      const r = await fetch(state.apiBase + "/api/admin/" + action, { method: "POST", headers: { "X-Admin-Pass": state.adminPass } });
      const j = await r.json().catch(() => ({}));
      if (r.status === 401) { msg.textContent = "管理员密码已失效，请重新验证"; return; }
      msg.textContent = j.ok ? "已执行：" + action : ("失败：" + (j.error || r.status));
      refreshStatus();
    } catch (e) { msg.textContent = "请求失败：隧道可能已失效，请刷新页面等待自动重建"; }
  }
  $("btn-block").onclick = () => { if (confirm("确定立即切断所有代理连接？")) adminPost("block"); };
  $("btn-resume").onclick = () => adminPost("resume");
  $("btn-refresh").onclick = () => {
    // 蓝绿切换：supervisor 立即把热备提升为 active，旧地址保留临时连接，不阻塞当前请求
    const msg = $("admin-action-msg");
    msg.textContent = "正在切换新配置（蓝绿重建，不中断现有连接）…";
    fetch(state.apiBase + "/api/admin/refresh", { method: "POST", headers: { "X-Admin-Pass": state.adminPass } })
      .then(r => r.json().catch(() => ({})).then(j => ({ status: r.status, j })))
      .then(({ status, j }) => {
        if (status === 401) { msg.textContent = "管理员密码已失效，请重新验证"; return; }
        if (j.ok && j.queued && !j.promoted) {
          msg.textContent = "已提交：正在后台准备新隧道，约 30–60 秒后切换完成；届时刷新页面即可。当前连接不受影响。";
        } else if (j.ok && j.promoted) {
          msg.textContent = "已完成切换：新的客户端隧道地址为 " + j.tunnel_url + "；旧地址连接会继续保留一段时间。页面稍后刷新即可重新下载配置。";
          // 立即刷新客户端配置包（后台异步渲染并推送，稍后生效）
          state.apiBase = j.admin_url || state.apiBase;
          refreshStatus().catch(() => {});
          setTimeout(() => { try { localStorage.setItem("fp_admin_base", state.apiBase); } catch (e) {} }, 100);
        } else {
          msg.textContent = "切换失败：" + (j.error || status);
        }
      })
      .catch(() => { msg.textContent = "请求失败：管理隧道不可达，请检查网络或刷新页面"; });
  };
  $("btn-reload").onclick = () => refreshStatus();

  async function refreshStatus() {
    try {
      const r = await fetch(state.apiBase + "/api/status", { cache: "no-store" });
      const s = await r.json();
      $("a-core").textContent = s.core_active === "active" ? "运行中" : s.core_active;
      $("a-tunnel").textContent = s.tunnel_active === "active" ? "运行中" : s.tunnel_active;
      $("a-blocked").textContent = s.blocked ? ("已切断" + (s.blocked_reason ? "（" + s.blocked_reason + "）" : "")) : "正常";
      $("a-reset").textContent = s.quota.reset_at || "-";
      const q = s.quota;
      $("a-quota-text").textContent = `${q.used_gb} GB / ${q.limit_gb} GB`;
      $("a-quota-pct").textContent = q.percent + "%";
      $("a-quota-bar").style.width = Math.min(100, q.percent) + "%";
      $("a-quota-period").textContent = "周期：" + (q.period_start || "-") + " → " + (q.reset_at || "-");
      $("a-url").textContent = s.tunnel_url || "-";
      $("a-admin-url").textContent = s.admin_url || "-";
      $("a-tupd").textContent = s.tunnel_updated_at || "-";
      $("a-cupd").textContent = s.config_updated_at || "-";
      $("a-crawl").textContent = s.free_crawled_at || "-";
    } catch (e) {
      $("admin-action-msg").textContent = "状态刷新失败：隧道可能已失效，等待 watchdog 自动重建后重新进入管理端";
    }
  }
})();
