/* SubAtlas front-end — vanilla JS, no build step. */
(() => {
  "use strict";

  const $ = (sel, root = document) => root.querySelector(sel);
  const state = {
    domain: null,
    page: 1,
    limit: 100,
    q: "",
    live: false,
    sort: "status",
    total: 0,
    pages: 1,
    rows: [],
    meta: null,
    sources: [],
    poll: null,
  };

  const nf = new Intl.NumberFormat("en-US");
  const esc = (s) =>
    String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

  function ago(ts) {
    if (!ts) return "never";
    const s = Math.max(0, Date.now() / 1000 - ts);
    if (s < 60) return "just now";
    if (s < 3600) return `${Math.floor(s / 60)}m ago`;
    if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
    if (s < 86400 * 30) return `${Math.floor(s / 86400)}d ago`;
    return new Date(ts * 1000).toLocaleDateString();
  }

  function safeUrl(value) {
    try {
      const url = new URL(value, location.origin);
      return url.protocol === "http:" || url.protocol === "https:" ? url.href : null;
    } catch {
      return null;
    }
  }

  async function api(path, options) {
    const response = await fetch(path, options);
    let body = null;
    try {
      body = await response.json();
    } catch {
      /* non-JSON */
    }
    if (!response.ok) {
      const message = (body && body.detail) || `Request failed (${response.status})`;
      const error = new Error(typeof message === "string" ? message : "Request failed");
      error.status = response.status;
      throw error;
    }
    return body;
  }

  /* ------------------------------------------------------------- boot */
  async function boot() {
    bind();
    $("#term-origin").textContent = location.origin;
    loadStats();
    loadSources();
    const match = location.pathname.match(/^\/d\/(.+)$/);
    const query = new URLSearchParams(location.search).get("d");
    const initial = match ? decodeURIComponent(match[1]) : query;
    if (initial) {
      $("#q").value = initial;
      startScan(initial, false);
    }
  }

  async function loadStats() {
    try {
      const stats = await api("/api/stats");
      $("#fact-subs").textContent = nf.format(stats.subdomains || 0);
      if (stats.subdomains) $("#fact-subs").title = `${nf.format(stats.domains)} domains indexed`;
    } catch {
      /* offline */
    }
  }

  async function loadSources() {
    try {
      const data = await api("/api/sources");
      state.sources = data.sources || [];
      $("#source-grid").innerHTML = state.sources
        .map(
          (s) => `<div class="source-item ${s.active ? "" : "off"}">
            <b>${esc(s.name)}</b>
            <span>${esc(s.description)}</span>
            ${s.keyed ? `<span class="key${s.active ? "" : " off"}">${s.active ? "on" : "key"}</span>` : ""}
          </div>`
        )
        .join("");
      const active = state.sources.filter((s) => s.active).length;
      $("#fact-sources").textContent = active;
      $("#sources-note").textContent =
        `${active} sources are queried on every scan — ${state.sources.length} are supported. ` +
        "Each host records exactly which ones reported it.";
    } catch {
      /* offline */
    }
  }

  /* ------------------------------------------------------------ events */
  function bind() {
    $("#search-form").addEventListener("submit", (event) => {
      event.preventDefault();
      startScan($("#q").value, false);
    });

    document.querySelectorAll("[data-domain]").forEach((button) => {
      button.addEventListener("click", () => {
        $("#q").value = button.dataset.domain;
        startScan(button.dataset.domain, false);
      });
    });

    $("#q").addEventListener("input", () => {
      const value = $("#q").value.trim();
      if (value) localStorage.setItem("subatlas:last", value);
    });

    $("#filter").addEventListener(
      "input",
      debounce(() => {
        state.q = $("#filter").value.trim();
        state.page = 1;
        if (state.domain) loadDomain();
      }, 320)
    );
    $("#live-only").addEventListener("change", (event) => {
      state.live = event.target.checked;
      state.page = 1;
      if (state.domain) loadDomain();
    });
    $("#sort").addEventListener("change", (event) => {
      state.sort = event.target.value;
      state.page = 1;
      if (state.domain) loadDomain();
    });
    $("#prev").addEventListener("click", () => {
      if (state.page > 1) {
        state.page -= 1;
        loadDomain();
      }
    });
    $("#next").addEventListener("click", () => {
      if (state.page < state.pages) {
        state.page += 1;
        loadDomain();
      }
    });
    $("#rescan").addEventListener("click", () => state.domain && startScan(state.domain, true));
    $("#close-results").addEventListener("click", closeResults);

    $("#tbl tbody").addEventListener("click", (event) => {
      const row = event.target.closest("tr[data-host]");
      if (!row) return;
      const record = state.rows.find((item) => item.host === row.dataset.host);
      if (record) openDrawer(record);
    });
    $("#backdrop").addEventListener("click", closeDrawer);
    $("#drawer-close").addEventListener("click", closeDrawer);

    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape") {
        closeDrawer();
      }
      if (event.key === "/" && document.activeElement.tagName !== "INPUT" && document.activeElement.tagName !== "SELECT") {
        event.preventDefault();
        $("#q").focus();
      }
    });

    window.addEventListener("popstate", () => {
      const match = location.pathname.match(/^\/d\/(.+)$/);
      if (match) {
        const domain = decodeURIComponent(match[1]);
        $("#q").value = domain;
        startScan(domain, false);
      } else {
        closeResults(true);
      }
    });
  }

  function debounce(fn, ms) {
    let timer = null;
    return (...args) => {
      clearTimeout(timer);
      timer = setTimeout(() => fn(...args), ms);
    };
  }

  /* ------------------------------------------------------------- scan */
  function normalize(input) {
    let value = String(input || "").trim().toLowerCase();
    value = value.replace(/^https?:\/\//, "").replace(/^www\./, "");
    value = value.split("/")[0].split("?")[0].split("@").pop().replace(/\.$/, "");
    return value;
  }

  async function startScan(raw, refresh) {
    const domain = normalize(raw);
    const valid = /^(?!-)[a-z0-9-]{1,63}(\.[a-z0-9-]{1,63})+$/.test(domain);
    if (!valid) {
      showPanel(domain || "invalid domain");
      setError("Enter a root domain like example.com — no scheme, path or spaces.");
      return;
    }
    $("#q").value = domain;
    if (refresh) $("#scan-btn").disabled = true;
    showPanel(domain);
    state.domain = domain;
    state.page = 1;
    state.q = "";
    $("#filter").value = "";
    $("#live-only").checked = false;
    state.live = false;
    resetProgress();
    history.pushState({ domain }, "", `/d/${encodeURIComponent(domain)}`);
    $("#results").scrollIntoView({ behavior: "smooth", block: "start" });

    try {
      const result = await api("/api/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ domain, refresh: Boolean(refresh) }),
      });
      if (result.cached) {
        stopPolling();
        $("#progress").hidden = true;
        await loadDomain();
        return;
      }
      pollJob(result.job_id);
    } catch (error) {
      $("#scan-btn").disabled = false;
      setError(error.message);
    }
  }

  function pollJob(jobId) {
    stopPolling();
    $("#progress").hidden = false;
    const tick = async () => {
      let job;
      try {
        job = await api(`/api/jobs/${encodeURIComponent(jobId)}`);
      } catch (error) {
        setError(error.message);
        stopPolling();
        return;
      }
      renderProgress(job);
      if (job.status === "done") {
        stopPolling();
        $("#scan-btn").disabled = false;
        await loadDomain();
      } else if (job.status === "error") {
        stopPolling();
        $("#scan-btn").disabled = false;
        setError(job.error || "Scan failed.");
      }
    };
    tick();
    state.poll = setInterval(tick, 800);
  }

  function stopPolling() {
    if (state.poll) clearInterval(state.poll);
    state.poll = null;
  }

  function resetProgress() {
    $("#progress").hidden = false;
    $("#phase").textContent = "Querying passive sources…";
    $("#prog-count").textContent = "";
    $("#bar-fill").style.width = "2%";
    $("#source-chips").innerHTML = state.sources
      .filter((s) => s.active)
      .map((s) => `<span class="chip" data-src="${esc(s.id)}"><span class="dot"></span>${esc(s.name)}</span>`)
      .join("");
    $("#r-badge").textContent = "scanning";
    $("#r-badge").className = "badge";
    $("#r-stats").innerHTML = "";
    $("#tbody").innerHTML = "";
    $("#empty").hidden = true;
    $("#result-count").textContent = "";
    $("#page-info").textContent = "1 / 1";
    $("#r-domain").textContent = state.domain || "—";
  }

  function renderProgress(job) {
    const progress = job.progress || {};
    const phase = job.phase || "collecting";
    let pct = 2;
    let label = "Querying passive sources…";
    let count = "";

    if (phase === "collecting") {
      pct = 4 + (progress.sources_total ? (progress.sources_done / progress.sources_total) * 52 : 0);
      label = "Querying passive sources";
      count = `${progress.sources_done || 0}/${progress.sources_total || 0} sources · ${nf.format(progress.hosts || 0)} hosts`;
    } else if (phase === "saving") {
      pct = 60;
      label = "Merging results into the index";
      count = `${nf.format(progress.hosts || 0)} hosts`;
    } else if (phase === "enriching") {
      pct = 62 + (progress.enrich_total ? (progress.enriched / progress.enrich_total) * 33 : 0);
      label = "Resolving DNS, HTTP and TLS";
      count = `${nf.format(progress.enriched || 0)}/${nf.format(progress.enrich_total || 0)} hosts`;
    } else if (phase === "dns-records") {
      pct = 97;
      label = "Collecting domain-level records";
      count = "";
    } else if (phase === "done") {
      pct = 100;
      label = "Done";
      count = `${nf.format(progress.hosts || 0)} hosts`;
    } else if (phase === "error") {
      pct = 100;
      label = "Scan failed";
      count = "";
    }

    $("#bar-fill").style.width = `${Math.min(100, pct)}%`;
    $("#phase").textContent = label;
    $("#prog-count").textContent = count;

    Object.entries(progress.events || {}).forEach(([id, evt]) => {
      let chip = $(`#source-chips [data-src="${CSS.escape(id)}"]`);
      if (!chip) {
        chip = document.createElement("span");
        chip.className = "chip";
        chip.dataset.src = id;
        $("#source-chips").appendChild(chip);
      }
      chip.className = `chip ${evt.ok ? "ok" : "fail"}`;
      chip.innerHTML = `<span class="dot"></span>${esc(id)} <span class="n">${evt.ok ? nf.format(evt.count) : "×"}</span>`;
      chip.title = evt.ok ? `${nf.format(evt.count)} hosts from ${id}` : `${id}: ${evt.error || "failed"}`;
    });
  }

  function setError(message) {
    $("#progress").hidden = false;
    $("#phase").textContent = "Scan failed";
    $("#phase").style.color = "var(--red)";
    $("#prog-count").textContent = "";
    $("#bar-fill").style.width = "0%";
    $("#bar-fill").style.background = "var(--red)";
    $("#r-badge").textContent = "error";
    $("#r-badge").className = "badge error";
    $("#tbody").innerHTML = "";
    $("#empty").hidden = false;
    $("#empty-text").textContent = message;
  }

  /* ----------------------------------------------------------- results */
  async function loadDomain() {
    if (!state.domain) return;
    const params = new URLSearchParams({
      page: state.page,
      limit: state.limit,
      sort: state.sort,
      live: state.live ? "true" : "false",
    });
    if (state.q) params.set("q", state.q);
    try {
      const data = await api(`/api/domain/${encodeURIComponent(state.domain)}?${params}`);
      state.rows = data.rows;
      state.total = data.total;
      state.pages = data.pages;
      state.meta = data.meta;
      renderMeta(data);
      renderStats(data);
      renderRows(data);
    } catch (error) {
      if (error.status === 404) {
        setError("Nothing indexed yet — the scan may still be running.");
      } else {
        setError(error.message);
      }
    }
  }

  function renderMeta(data) {
    $("#progress").hidden = true;
    $("#phase").style.color = "";
    $("#bar-fill").style.background = "";
    $("#r-domain").textContent = data.domain;
    const meta = data.meta;
    const status = meta.status || "ok";
    const badge = $("#r-badge");
    badge.className = `badge ${status}`;
    badge.textContent = `${status} · indexed ${ago(meta.indexed_at)}`;
    badge.title = `Last scan ${new Date(meta.indexed_at * 1000).toLocaleString()} · ${meta.scan_count} scans`;

    const failed = Object.entries(meta.source_errors || {}).filter(([key]) => !key.startsWith("_"));
    let note = $("#source-note");
    if (!note) {
      note = document.createElement("div");
      note.id = "source-note";
      note.className = "source-note";
      $("#r-stats").after(note);
    }
    if (failed.length) {
      const shown = failed.slice(0, 3).map(([key, value]) => `${key} (${String(value).slice(0, 42)})`);
      const extra = failed.length - shown.length;
      note.hidden = false;
      note.textContent =
        `${failed.length} source${failed.length > 1 ? "s" : ""} unavailable this run: ` +
        shown.join(", ") + (extra > 0 ? ` +${extra} more` : "");
    } else {
      note.hidden = true;
    }

    const base = `/api/export/${encodeURIComponent(data.domain)}`;
    $("#ex-csv").href = `${base}.csv`;
    $("#ex-json").href = `${base}.json`;
    $("#ex-txt").href = `${base}.txt`;
    $("#ex-csv").setAttribute("download", "");
    $("#ex-json").setAttribute("download", "");
    $("#ex-txt").setAttribute("download", "");
  }

  function renderStats(data) {
    const summary = data.summary || {};
    const stats = [
      { label: "Subdomains", value: nf.format(summary.subdomains || 0), cls: "" },
      { label: "Live on 80/443", value: nf.format(summary.live || 0), cls: "accent" },
      { label: "Resolved", value: nf.format(summary.resolved || 0), cls: "" },
      { label: "Certs expiring <30d", value: nf.format(summary.tls_expiring || 0), cls: summary.tls_expiring ? "warn" : "" },
    ];
    $("#r-stats").innerHTML = stats
      .map((s) => `<div class="stat ${s.cls}"><b>${s.value}</b><span>${s.label}</span></div>`)
      .join("");
  }

  function statusPill(row) {
    if (!row.http_live) return `<span class="pill dead">${row.resolved ? "no http" : "unresolved"}</span>`;
    const code = row.status_code || 0;
    const cls = `s${String(code).charAt(0)}`;
    return `<span class="pill ${cls}">${code}</span>`;
  }

  function tlsCell(row) {
    if (row.tls_days == null) return `<span class="tls">—</span>`;
    let cls = "good";
    if (row.tls_days < 0) cls = "bad";
    else if (row.tls_days < 30) cls = "warn";
    const text = row.tls_days < 0 ? "expired" : `${row.tls_days}d`;
    return `<span class="tls ${cls}" title="${esc(row.tls_issuer || "")} · ${new Date(row.tls_expires * 1000).toLocaleDateString()}">${text}</span>`;
  }

  function renderRows(data) {
    const tbody = $("#tbody");
    if (!data.rows.length) {
      tbody.innerHTML = "";
      $("#empty").hidden = false;
      $("#empty-text").textContent = state.q || state.live ? "No hosts match this filter." : "No hosts stored for this domain yet.";
    } else {
      $("#empty").hidden = true;
      tbody.innerHTML = data.rows
        .map((row) => {
          const address = row.a ? esc(row.a.split(",")[0].trim()) : row.cname ? `<span class="cn">→ ${esc(row.cname.split(",")[0].trim())}</span>` : "—";
          return `<tr data-host="${esc(row.host)}">
            <td><div class="host" title="${esc(row.host)}">${esc(row.host)}</div></td>
            <td><div class="addr">${address}</div></td>
            <td>${statusPill(row)}</td>
            <td class="col-title"><div class="title-cell" title="${esc(row.title || "")}">${esc(row.title || "—")}</div></td>
            <td class="col-server"><span class="srv">${esc(row.server || "—")}</span></td>
            <td class="col-cdn">${row.cdn ? `<span class="cdn-tag">${esc(row.cdn)}</span>` : `<span class="srv">—</span>`}</td>
            <td class="col-tls">${tlsCell(row)}</td>
            <td class="num src-count" title="${esc((row.sources || []).join(", "))}">${(row.sources || []).length}</td>
          </tr>`;
        })
        .join("");
    }
    const probed = data.summary && data.summary.enriched ? ` · ${nf.format(data.summary.enriched)} probed` : "";
    $("#result-count").textContent = `${nf.format(data.total)} host${data.total === 1 ? "" : "s"}${probed}`;
    $("#page-info").textContent = `${data.page} / ${data.pages}`;
    $("#prev").disabled = data.page <= 1;
    $("#next").disabled = data.page >= data.pages;
    $("#pager").hidden = data.pages <= 1;
  }

  /* ------------------------------------------------------------ drawer */
  function openDrawer(row) {
    $("#d-host").textContent = row.host;
    const url = row.final_url ? safeUrl(row.final_url) : `https://${row.host}/`;
    const kv = [];
    if (row.a) kv.push(["A", row.a]);
    if (row.aaaa) kv.push(["AAAA", row.aaaa]);
    if (row.cname) kv.push(["CNAME", row.cname]);
    if (row.server) kv.push(["Server", row.server]);
    if (row.cdn) kv.push(["CDN", row.cdn]);
    if (row.final_url) kv.push(["Final URL", row.final_url]);
    if (row.tls_issuer) kv.push(["Issuer", row.tls_issuer]);
    if (row.tls_expires) kv.push(["Expires", new Date(row.tls_expires * 1000).toLocaleString()]);
    if (row.tls_valid != null) kv.push(["Certificate", row.tls_valid ? "trusted" : "untrusted / expired"]);
    kv.push(["First seen", new Date(row.first_seen * 1000).toLocaleString()]);
    kv.push(["Last seen", `${new Date(row.last_seen * 1000).toLocaleString()} (${ago(row.last_seen)})`]);

    const apex = (state.meta && state.meta.apex) || {};
    const apexRows = [];
    if (apex.mx && apex.mx.length) apexRows.push(["MX", apex.mx.join(", ")]);
    if (apex.ns && apex.ns.length) apexRows.push(["NS", apex.ns.join(", ")]);
    if (apex.txt && apex.txt.length) {
      const shown = apex.txt.slice(0, 5);
      const extra = apex.txt.length - shown.length;
      apexRows.push(["TXT", shown.join(" · ") + (extra > 0 ? ` · +${extra} more` : "")]);
    }

    $("#d-body").innerHTML = `
      <div class="d-section">
        <div class="d-tags">
          ${statusPill(row)}
          ${row.title ? `<span class="d-tag">${esc(row.title)}</span>` : ""}
        </div>
        <div class="d-actions">
          ${url ? `<a class="btn btn-ghost btn-xs" href="${esc(url)}" target="_blank" rel="noopener noreferrer">Open page ↗</a>` : ""}
          <button class="btn btn-ghost btn-xs" data-copy="${esc(row.host)}">Copy host</button>
        </div>
      </div>
      <div class="d-section">
        <h4>Network</h4>
        <dl class="kv">${kv.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join("")}</dl>
      </div>
      ${
        apexRows.length
          ? `<div class="d-section"><h4>Domain records (${esc(state.domain || "")})</h4>
             <dl class="kv">${apexRows.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join("")}</dl></div>`
          : ""
      }
      ${
        (row.tech || []).length
          ? `<div class="d-section"><h4>Detected stack</h4><div class="d-tags">${row.tech
              .map((t) => `<span class="d-tag">${esc(t)}</span>`)
              .join("")}</div></div>`
          : ""
      }
      <div class="d-section">
        <h4>Reported by</h4>
        <div class="d-tags">${(row.sources || [])
          .map((s) => `<span class="d-tag src">${esc(s)}</span>`)
          .join("")}</div>
      </div>`;

    $("#d-body")
      .querySelectorAll("[data-copy]")
      .forEach((button) =>
        button.addEventListener("click", async () => {
          try {
            await navigator.clipboard.writeText(button.dataset.copy);
            button.textContent = "Copied";
            setTimeout(() => (button.textContent = "Copy host"), 1400);
          } catch {
            button.textContent = "Copy failed";
          }
        })
      );

    $("#drawer").classList.add("open");
    $("#drawer").setAttribute("aria-hidden", "false");
    $("#backdrop").hidden = false;
    document.body.style.overflow = "hidden";
  }

  function closeDrawer() {
    $("#drawer").classList.remove("open");
    $("#drawer").setAttribute("aria-hidden", "true");
    $("#backdrop").hidden = true;
    document.body.style.overflow = "";
  }

  function showPanel(domain) {
    $("#results-wrap").hidden = false;
    $("#r-domain").textContent = domain;
  }

  function closeResults(fromHistory) {
    stopPolling();
    state.domain = null;
    $("#results-wrap").hidden = true;
    $("#tbody").innerHTML = "";
    $("#r-stats").innerHTML = "";
    $("#scan-btn").disabled = false;
    if (!fromHistory) history.pushState({}, "", "/");
  }

  boot();
})();
