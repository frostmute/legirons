/* LegIrons Showcase — Interactive Telemetry, Live Gate & Diagram Logic */
(() => {
  const prefersReducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  /* ── 1. Ambient Canvas: Containment Lattice + Orbital Arc ── */
  const canvas = document.getElementById('field-canvas');
  if (canvas && !prefersReducedMotion) {
    const ctx = canvas.getContext('2d');
    let width = 0;
    let height = 0;
    let dpr = 1;
    let rafId = 0;
    const pointer = { x: 0.5, y: 0.3, tx: 0.5, ty: 0.3 };

    const nodes = Array.from({ length: 42 }, (_, i) => ({
      angle: (i / 42) * Math.PI * 2,
      radius: 0.16 + (i % 5) * 0.085,
      speed: (i % 2 === 0 ? 1 : -1) * (0.00018 + (i % 7) * 0.00004),
      size: 1.1 + (i % 3) * 0.55,
      tone: i % 6 === 0 ? '244, 189, 97' : '105, 210, 196',
    }));

    const resize = () => {
      dpr = Math.min(window.devicePixelRatio || 1, 2);
      width = window.innerWidth;
      height = window.innerHeight;
      canvas.width = Math.round(width * dpr);
      canvas.height = Math.round(height * dpr);
      canvas.style.width = `${width}px`;
      canvas.style.height = `${height}px`;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    };

    window.addEventListener('resize', resize, { passive: true });
    window.addEventListener('pointermove', (e) => {
      pointer.tx = e.clientX / Math.max(width, 1);
      pointer.ty = e.clientY / Math.max(height, 1);
    }, { passive: true });

    resize();

    const draw = (t) => {
      pointer.x += (pointer.tx - pointer.x) * 0.04;
      pointer.y += (pointer.ty - pointer.y) * 0.04;

      ctx.clearRect(0, 0, width, height);

      const cx = width * (0.5 + (pointer.x - 0.5) * 0.04);
      const cy = height * (0.34 + (pointer.y - 0.5) * 0.03);
      const baseR = Math.min(width, height) * 0.44;

      // Subtle concentric containment rings (shackle motif)
      ctx.save();
      ctx.strokeStyle = 'rgba(105, 210, 196, 0.065)';
      ctx.lineWidth = 1;
      [0.48, 0.72, 1.0].forEach((m, idx) => {
        ctx.beginPath();
        ctx.setLineDash(idx === 1 ? [6, 10] : []);
        ctx.arc(cx, cy, baseR * m, 0, Math.PI * 2);
        ctx.stroke();
      });
      ctx.setLineDash([]);

      // Rotating segmented teal arc
      const spin = t * 0.00018;
      ctx.strokeStyle = 'rgba(105, 210, 196, 0.22)';
      ctx.lineWidth = 1.6;
      ctx.beginPath();
      ctx.arc(cx, cy, baseR * 0.72, spin, spin + Math.PI * 0.42);
      ctx.stroke();

      ctx.strokeStyle = 'rgba(244, 189, 97, 0.16)';
      ctx.beginPath();
      ctx.arc(cx, cy, baseR * 0.72, spin + Math.PI, spin + Math.PI + Math.PI * 0.28);
      ctx.stroke();
      ctx.restore();

      // Orbiting telemetry nodes
      const pts = [];
      for (const n of nodes) {
        n.angle += n.speed * 16;
        const px = cx + Math.cos(n.angle) * (baseR * n.radius * 2.15);
        const py = cy + Math.sin(n.angle) * (baseR * n.radius * 1.45);
        pts.push({ x: px, y: py, tone: n.tone, size: n.size });
      }

      // Faint proximity links
      ctx.lineWidth = 0.7;
      for (let i = 0; i < pts.length; i++) {
        for (let j = i + 1; j < pts.length; j++) {
          const dx = pts[i].x - pts[j].x;
          const dy = pts[i].y - pts[j].y;
          const d = dx * dx + dy * dy;
          if (d < 13000) {
            const alpha = (1 - d / 13000) * 0.075;
            ctx.strokeStyle = `rgba(105, 210, 196, ${alpha.toFixed(3)})`;
            ctx.beginPath();
            ctx.moveTo(pts[i].x, pts[i].y);
            ctx.lineTo(pts[j].x, pts[j].y);
            ctx.stroke();
          }
        }
      }

      for (const p of pts) {
        ctx.fillStyle = `rgba(${p.tone}, 0.55)`;
        ctx.beginPath();
        ctx.arc(p.x, p.y, p.size, 0, Math.PI * 2);
        ctx.fill();
      }

      rafId = requestAnimationFrame(draw);
    };

    rafId = requestAnimationFrame(draw);
    document.addEventListener('visibilitychange', () => {
      if (document.hidden) {
        cancelAnimationFrame(rafId);
      } else {
        rafId = requestAnimationFrame(draw);
      }
    });
  }

  /* ── 2. Mobile menu toggle ────────────────────────────────── */
  const navToggle = document.getElementById('nav-toggle');
  const mobileMenu = document.getElementById('mobile-menu');
  if (navToggle && mobileMenu) {
    navToggle.addEventListener('click', () => {
      const open = mobileMenu.hidden;
      mobileMenu.hidden = !open;
      navToggle.setAttribute('aria-expanded', String(open));
    });
    mobileMenu.querySelectorAll('a').forEach((a) => {
      a.addEventListener('click', () => {
        mobileMenu.hidden = true;
        navToggle.setAttribute('aria-expanded', 'false');
      });
    });
  }

  /* ── 3. Scroll reveal ─────────────────────────────────────── */
  const reveals = document.querySelectorAll('.reveal');
  if (prefersReducedMotion || !('IntersectionObserver' in window)) {
    reveals.forEach((el) => el.classList.add('is-visible'));
  } else {
    const io = new IntersectionObserver((entries) => {
      for (const entry of entries) {
        if (entry.isIntersecting) {
          entry.target.classList.add('is-visible');
          io.unobserve(entry.target);
        }
      }
    }, { threshold: 0.05 });
    reveals.forEach((el) => io.observe(el));
    window.setTimeout(() => {
      reveals.forEach((el) => el.classList.add('is-visible'));
    }, 1200);
  }

  /* ── 4. Toast & Clipboard helper ──────────────────────────── */
  const toastEl = document.getElementById('toast');
  let toastTimer = 0;
  const showToast = (msg) => {
    if (!toastEl) return;
    toastEl.textContent = msg;
    toastEl.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = window.setTimeout(() => { toastEl.hidden = true; }, 1900);
  };

  const copyText = async (text) => {
    try {
      await navigator.clipboard.writeText(text);
      showToast(`Copied: ${text.split('\n')[0].slice(0, 42)}`);
    } catch {
      showToast('Copy unavailable in this context');
    }
  };

  document.querySelectorAll('[data-copy]').forEach((btn) => {
    btn.addEventListener('click', () => copyText(btn.getAttribute('data-copy')));
  });

  /* ── 5. Interactive Live Gate Simulation ──────────────────── */
  const termEl = document.getElementById('sim-terminal');
  const termStateEl = document.getElementById('sim-term-state');
  const connEl = document.getElementById('sim-conn');
  const connLabelEl = document.getElementById('sim-conn-label');
  const winnerEl = document.getElementById('sim-winner');
  const approvalCardEl = document.getElementById('sim-approval-card');
  const approvalBodyEl = document.getElementById('sim-approval-body');
  const timerEl = document.getElementById('sim-timer');
  const eventsEl = document.getElementById('sim-events');
  const eventCountEl = document.getElementById('sim-event-count');

  const btnTermApprove = document.getElementById('term-approve');
  const btnTermDeny = document.getElementById('term-deny');
  const btnTermKill = document.getElementById('term-kill');
  const btnWebApprove = document.getElementById('web-approve');
  const btnWebDeny = document.getElementById('web-deny');
  const btnWebKill = document.getElementById('web-kill');

  const scenarios = {
    'git-status': {
      kind: 'allow',
      argv: 'git status',
      cwd: '/home/dev/acme-api',
      rule: 'git.status',
      reason: 'matched [cli.git].allow',
      output: 'On branch main\nnothing to commit, working tree clean',
    },
    'git-push': {
      kind: 'approval',
      id: 'approval_01J9F7',
      argv: 'git push origin main',
      cwd: '/home/dev/acme-api',
      rule: 'git.push',
      reason: 'matched [cli.git].require_approval',
      exec: '/usr/bin/git',
      afterApprove: 'To github.com:acme/api.git\n   4c1a90e..e82b44d  main -> main',
    },
    'gh-merge': {
      kind: 'approval',
      id: 'approval_01J9F9',
      argv: 'gh pr merge 42',
      cwd: '/home/dev/acme-api',
      rule: 'gh.pr.merge',
      reason: 'matched [cli.gh].require_approval',
      exec: '/usr/bin/gh',
      afterApprove: '✓ Merged pull request #42 (main)',
    },
    'mcp-merge': {
      kind: 'approval',
      id: 'approval_01J9G2',
      argv: 'github / merge_pull_request',
      cwd: 'args sha256:9f2c…41b8',
      rule: 'mcp.github.merge_pull_request',
      reason: 'matched [mcp.servers.github.rules].require_approval',
      exec: 'https://api.githubcopilot.com/mcp/',
      afterApprove: '{"merged": true, "sha": "e82b44d"} (mcp.completed: 342ms)',
    },
    'mcp-delete': {
      kind: 'deny',
      argv: 'stripe / delete_customer',
      cwd: 'args sha256:7d11…aa04',
      rule: 'mcp.stripe.delete_customer',
      reason: 'matched [mcp.servers.stripe.rules].deny',
    },
  };

  let simState = {
    killed: false,
    pending: null,
    events: [],
    ttl: 300,
    timerId: 0,
  };

  const escapeHtml = (str) => String(str)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;');

  const pushEvent = (name, meta, tone = '') => {
    simState.events.unshift({ name, meta, tone });
    eventsEl.innerHTML = simState.events.map((ev) => `
      <li class="event-row">
        <span class="event-row__name ${ev.tone ? `event-row__name--${ev.tone}` : ''}">${escapeHtml(ev.name)}</span>
        <span class="event-row__meta">${escapeHtml(ev.meta)}</span>
      </li>
    `).join('');
    eventCountEl.textContent = `${simState.events.length} event${simState.events.length === 1 ? '' : 's'}`;
  };

  const appendLine = (text, cls = '') => {
    const span = document.createElement('span');
    span.className = `tline ${cls}`;
    span.textContent = text;
    termEl.appendChild(span);
    termEl.scrollTop = termEl.scrollHeight;
  };

  const formatTtl = (sec) => {
    const m = String(Math.floor(sec / 60)).padStart(2, '0');
    const s = String(sec % 60).padStart(2, '0');
    return `TTL ${m}:${s}`;
  };

  const setButtons = () => {
    const hasPending = Boolean(simState.pending) && !simState.killed;
    btnTermApprove.disabled = !hasPending;
    btnTermDeny.disabled = !hasPending;
    btnWebApprove.disabled = !hasPending;
    btnWebDeny.disabled = !hasPending;
    btnTermKill.disabled = simState.killed;
    btnWebKill.disabled = simState.killed;
  };

  const stopTimer = () => {
    clearInterval(simState.timerId);
    simState.timerId = 0;
  };

  const renderApprovalCard = () => {
    if (!simState.pending || simState.killed) {
      approvalCardEl.classList.remove('is-pending');
      timerEl.textContent = simState.killed ? 'GATE CLOSED (410)' : 'IDLE';
      approvalBodyEl.innerHTML = simState.killed
        ? `<p class="approval-empty-copy">Run terminated. Authorization and console mutation gates are closed; further POSTs return HTTP <code>410 Gone</code>.</p>`
        : `<p class="approval-empty-copy">No pending approval. The console never creates authority; it can only resolve the run's single active request.</p>`;
      return;
    }
    const p = simState.pending;
    approvalCardEl.classList.add('is-pending');
    timerEl.textContent = formatTtl(simState.ttl);
    approvalBodyEl.innerHTML = `
      <dl class="approval-dl mono">
        <div><dt>Action</dt><dd>${escapeHtml(p.argv)}</dd></div>
        <div><dt>Binding</dt><dd>${escapeHtml(p.cwd)}</dd></div>
        <div><dt>Rule</dt><dd>${escapeHtml(p.rule)}</dd></div>
        <div><dt>Approval ID</dt><dd>${escapeHtml(p.id)}</dd></div>
      </dl>
    `;
  };

  const resetSim = (initialAction = 'git-push') => {
    stopTimer();
    simState = { killed: false, pending: null, events: [], ttl: 300, timerId: 0 };
    termEl.innerHTML = '';
    eventsEl.innerHTML = '';
    winnerEl.textContent = '—';
    termStateEl.textContent = 'RUNNING';
    termStateEl.className = 'chrome__pill mono';
    connEl.className = 'conn-badge mono';
    connLabelEl.textContent = 'LIVE';

    appendLine('legiron: operator console: http://127.0.0.1:41932/#token=8f3c…a10e', 'tline--teal');
    appendLine('legiron: pgid=48291 manifest=enforced(pgid,env),cooperative(git,gh,mcp)', 'tline--dim');
    pushEvent('run.started', 'pgid=48291 · sync_data');
    runScenario(initialAction);
  };

  const runScenario = (key) => {
    if (simState.killed) {
      resetSim(key);
      return;
    }
    const sc = scenarios[key];
    if (!sc) return;

    document.querySelectorAll('.trigger-btn').forEach((b) => {
      b.classList.toggle('is-active', b.getAttribute('data-action') === key);
    });

    stopTimer();
    simState.pending = null;
    appendLine('');
    appendLine(`$ ${sc.argv}`, 'tline--muted');
    pushEvent('tool.request', sc.rule);

    if (sc.kind === 'allow') {
      pushEvent('tool.allow', `${sc.rule} · instant`, 'enforced');
      appendLine(sc.output, 'tline--green');
      termStateEl.textContent = 'RUNNING';
      termStateEl.className = 'chrome__pill mono';
      renderApprovalCard();
      setButtons();
      return;
    }

    if (sc.kind === 'deny') {
      pushEvent('tool.deny', `${sc.rule} · policy`, 'danger');
      appendLine(`legiron: blocked through managed path (${sc.reason})`, 'tline--coral');
      termStateEl.textContent = 'RUNNING';
      termStateEl.className = 'chrome__pill mono';
      renderApprovalCard();
      setButtons();
      return;
    }

    // Requires human approval
    simState.pending = sc;
    simState.ttl = 300;
    pushEvent('approval.required', sc.id, 'amber');
    pushEvent('approval.activated', 'TCIFLUSH · FIFO head', 'amber');

    const box = document.createElement('div');
    box.className = 'prompt-box';
    box.innerHTML =
      `<span class="tline tline--amber">LEGIRON APPROVAL</span>` +
      `<span class="tline">  ${escapeHtml(sc.argv)}</span>` +
      `<span class="tline tline--muted">  binding: ${escapeHtml(sc.cwd)}</span>` +
      `<span class="tline tline--muted">  rule:    ${escapeHtml(sc.rule)}</span>` +
      `<span class="tline tline--amber">  [a] approve once  [d] deny  [k] kill run<span class="cursor-blink" aria-hidden="true"></span></span>`;
    termEl.appendChild(box);
    termEl.scrollTop = termEl.scrollHeight;

    termStateEl.textContent = 'PAUSED (PGID)';
    termStateEl.className = 'chrome__pill mono is-paused';

    simState.timerId = window.setInterval(() => {
      if (simState.ttl > 0) {
        simState.ttl -= 1;
        timerEl.textContent = formatTtl(simState.ttl);
      } else {
        resolveSim('deny', 'timeout');
      }
    }, 1000);

    renderApprovalCard();
    setButtons();
  };

  const resolveSim = (decision, source) => {
    stopTimer();
    if (simState.killed) return;

    const p = simState.pending;
    if (decision === 'kill') {
      simState.killed = true;
      simState.pending = null;
      winnerEl.textContent = source;
      if (p) {
        pushEvent('approval.killed', `source="${source}"`, 'danger');
        pushEvent('tool.deny', p.rule, 'danger');
      }
      pushEvent('run.kill_requested', `source="${source}"`, 'danger');
      pushEvent('supervisor.cleanup', 'kill(-48291, TERM -> KILL)', 'danger');
      pushEvent('process.exit', 'status=137 · listener closed');
      appendLine(`^ kill run requested via ${source} — group 48291 terminated`, 'tline--coral');
      termStateEl.textContent = 'KILLED';
      termStateEl.className = 'chrome__pill mono is-killed';
      connEl.className = 'conn-badge mono is-closed';
      connLabelEl.textContent = 'CLOSED (410)';
      renderApprovalCard();
      setButtons();
      return;
    }

    if (!p) return;
    simState.pending = null;
    winnerEl.textContent = source;
    termStateEl.textContent = 'RUNNING';
    termStateEl.className = 'chrome__pill mono';

    if (decision === 'approve') {
      pushEvent('approval.approved', `source="${source}" · synced`, 'enforced');
      pushEvent('tool.allow', `${p.rule} · synced`, 'enforced');
      appendLine(`✓ approved once via ${source} (sync_data durable before exec)`, 'tline--teal');
      appendLine(p.afterApprove, 'tline--green');
    } else {
      pushEvent('approval.denied', `source="${source}"`, 'amber');
      pushEvent('tool.deny', p.rule, 'danger');
      appendLine(`✕ denied via ${source} — action blocked through managed path`, 'tline--coral');
    }

    renderApprovalCard();
    setButtons();
  };

  document.querySelectorAll('.trigger-btn').forEach((btn) => {
    btn.addEventListener('click', () => runScenario(btn.getAttribute('data-action')));
  });
  document.getElementById('sim-reset').addEventListener('click', () => resetSim('git-push'));
  document.querySelectorAll('[data-resolve]').forEach((btn) => {
    btn.addEventListener('click', () => resolveSim(btn.getAttribute('data-resolve'), btn.getAttribute('data-source')));
  });

  // Boot with the iconic git push approval paused and ready
  resetSim('git-push');

  /* ── 6. Enforcement Manifest Filter ───────────────────────── */
  const filterPills = document.querySelectorAll('.filter-pill');
  const mcards = document.querySelectorAll('.mcard');
  filterPills.forEach((pill) => {
    pill.addEventListener('click', () => {
      const f = pill.getAttribute('data-filter');
      filterPills.forEach((p) => {
        const active = p === pill;
        p.classList.toggle('is-active', active);
        p.setAttribute('aria-selected', String(active));
      });
      mcards.forEach((card) => {
        const show = f === 'all' || card.getAttribute('data-level') === f;
        card.classList.toggle('is-hidden', !show);
      });
    });
  });

  /* ── 7. Interactive Architecture Node Inspector ───────────── */
  const archInfo = {
    child: {
      badge: 'Enforced',
      badgeClass: 'level-badge--enforced',
      file: 'src/supervisor.rs · src/isolate.rs',
      title: 'Agent Child (PGID Root)',
      body: 'Launched in a fresh Unix process group using <code>setpgid</code> semantics with scrubbed secrets, <code>LEGIRON_WRAPPED_TOOLS</code>, and a private <code>wrappers/</code> directory prepended to <code>PATH</code>. Opt-in <code>--isolate</code> wraps execution in Linux <code>bubblewrap</code> user, mount, PID, IPC, UTS, and network namespaces with <code>--die-with-parent</code>.',
      fail: 'Exit codes 130 / 143 preserved; missing <code>bwrap</code> or user namespaces under <code>--isolate</code> fail closed.',
      limit: 'In default mode, runs as the same UID and <code>setsid</code> escapes the original PGID.',
    },
    git: {
      badge: 'Cooperative',
      badgeClass: 'level-badge--cooperative',
      file: 'src/wrappers.rs · src/policy.rs · src/ipc.rs',
      title: 'Managed wrappers/<tool>',
      body: 'Multicall symlinks to canonical <code>legiron</code> placed first in child <code>PATH</code> for <code>git</code>, built-in <code>gh</code>/<code>npm</code>/<code>cargo</code>/<code>kubectl</code>/<code>terraform</code> profiles, and custom <code>[cli.&lt;tool&gt;]</code> rules (with dedicated non-symlink binary overlays under <code>--isolate</code>). Force-pushes, destructive ops, and shell aliases require approval by default; unrecognized Git global options fail closed.',
      fail: 'Disconnect, malformed frame, non-UTF-8 argv, or audit failure prevents real binary exec.',
      limit: 'Without <code>--isolate</code>, absolute paths or altered <code>PATH</code> bypass interception.',
    },
    mcp: {
      badge: 'Cooperative',
      badgeClass: 'level-badge--cooperative',
      file: 'src/mcp.rs · src/mcp/stdio.rs',
      title: 'MCP Proxy & Stdio Servers',
      body: 'Ephemeral <code>127.0.0.1</code> Streamable HTTP proxy (bridged via <code>mcp.sock</code> under <code>--isolate</code>) plus supervisor-spawned <code>transport = "stdio"</code> servers with <code>secret_env</code> injection. Evaluates <code>tools/call</code> with canonical JSON SHA-256 hashing and policy v2 <code>arg_rules</code>.',
      fail: 'Unknown servers and arg type mismatches fail closed; closing the authorization gate cancels active upstream work.',
      limit: 'Without <code>--isolate</code>, cannot block clients that bypass <code>LEGIRON_MCP_URL</code> directly.',
    },
    dns: {
      badge: 'Cancellable',
      badgeClass: 'level-badge--observe',
      file: 'src/mcp/transport.rs',
      title: 'DNS Helper & HTTPS Transport',
      body: 'Resolves hostnames inside a cancellable child helper (<code>--legiron-internal-resolve</code>) and connects over nonblocking sockets with cancellation polling. Disables redirects and environment HTTP proxies.',
      fail: 'Helper is killed and reaped on cancellation; non-HTTPS non-loopback URLs rejected at startup.',
      limit: 'Shutdown still depends on normal OS scheduling and kernel behavior.',
    },
    coordinator: {
      badge: 'Enforced (FIFO)',
      badgeClass: 'level-badge--enforced',
      file: 'src/approval.rs · src/console.rs · src/notify.rs',
      title: 'Shared ApprovalCoordinator',
      body: 'Serializes terminal (<code>/dev/tty</code>) and web (<code>127.0.0.1/#token=</code>) decisions through one first-winner transition. Runs <code>tcflush(TCIFLUSH)</code>, redacts secrets, escapes control/bidi chars, and discards decision lines &gt; 64 bytes. Opt-in <code>--notify</code> / <code>--bell</code> alert on pending approvals.',
      fail: 'Missing terminal with no web resolver denies immediately; 5-minute queue-inclusive TTL expires closed.',
      limit: 'Token is readable by same-UID processes inspecting terminal output or browser memory.',
    },
    cleanup: {
      badge: 'Enforced',
      badgeClass: 'level-badge--enforced',
      file: 'src/supervisor.rs · src/isolate.rs',
      title: 'Bounded TERM → KILL Sweep',
      body: 'After root exit or Kill, closes authorization and console gates first, cancels pending approvals, probes only the saved negative PGID, sends <code>SIGTERM</code>, polls, and escalates to <code>SIGKILL</code>. Under <code>--isolate</code>, <code>bwrap_pid_namespace</code> terminates every descendant inside the sandbox PID namespace.',
      fail: 'Every cleanup leg (audit, socket inode check, wrapper unlink, console, run.lock) runs independently.',
      limit: 'In default mode, processes that called <code>setsid</code> survive by design (proven by regression test).',
    },
    audit: {
      badge: 'Observe · 0600',
      badgeClass: 'level-badge--observe',
      file: 'src/events.rs · src/runs.rs',
      title: 'events.jsonl & metadata.json',
      body: 'Exclusively created with final-component no-follow and exact descriptor modes. Writes flow through one retained <code>O_APPEND</code> descriptor held under a mutex across <code>write_all</code> and <code>sync_data</code>. Read-only inspection via <code>runs list</code>, <code>runs show</code> (with post-run review), and <code>runs tail</code>.',
      fail: 'Any write/sync failure permanently poisons the writer; subsequent managed actions fail closed.',
      limit: 'Not tamper-proof against same-UID direct inode modification, rename, or unlink.',
    },
  };

  const inspBadge = document.getElementById('insp-badge');
  const inspFile = document.getElementById('insp-file');
  const inspTitle = document.getElementById('insp-title');
  const inspBody = document.getElementById('insp-body');
  const inspFacts = document.getElementById('insp-facts');

  const selectNode = (id) => {
    const info = archInfo[id];
    if (!info) return;
    document.querySelectorAll('.arch-node').forEach((n) => {
      n.classList.toggle('is-selected', n.getAttribute('data-node') === id);
    });
    inspBadge.textContent = info.badge;
    inspBadge.className = `level-badge ${info.badgeClass}`;
    inspFile.textContent = info.file;
    inspTitle.textContent = info.title;
    inspBody.innerHTML = info.body;
    inspFacts.innerHTML = `
      <div><span class="label">FAIL BEHAVIOR</span><span>${info.fail}</span></div>
      <div><span class="label">LIMITATION</span><span>${info.limit}</span></div>
    `;
  };

  document.querySelectorAll('.arch-node').forEach((node) => {
    const id = node.getAttribute('data-node');
    node.addEventListener('click', () => selectNode(id));
    node.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        selectNode(id);
      }
    });
  });

  /* ── 8. Quickstart Tabs ───────────────────────────────────── */
  const qsSnippets = {
    install: {
      label: 'Linux tarball into ~/.local/bin (glibc x86_64)',
      code: 'ver=v0.2.0\ntarget=x86_64-unknown-linux-gnu\ndir="${HOME}/.cache/legiron"\nmkdir -p "${dir}" "${HOME}/.local/bin"\ncurl -fsSL -o "${dir}/legiron-${ver}-${target}.tar.gz" \\\n  "https://github.com/frostmute/legirons/releases/download/${ver}/legiron-${ver}-${target}.tar.gz"\ncurl -fsSL -o "${dir}/SHA256SUMS" \\\n  "https://github.com/frostmute/legirons/releases/download/${ver}/SHA256SUMS"\n( cd "${dir}" && sha256sum -c SHA256SUMS --ignore-missing )\ntar -xzf "${dir}/legiron-${ver}-${target}.tar.gz" -C "${dir}"\ninstall -m 755 "${dir}/legiron-${ver}-${target}/legiron" "${HOME}/.local/bin/legiron"',
    },
    try: {
      label: 'ten minutes, no agent account, in a git checkout',
      code: 'legiron run sh -c "git status; git diff; git push origin HEAD"\n# a approve once, d deny, k kill the run\nlegiron runs show latest',
    },
    setup: {
      label: 'guided setup, policy validation, and rule explanation',
      code: 'legiron setup\nlegiron init --profile claude-code\nlegiron policy check ./legiron.toml --check-secrets\nlegiron policy explain ./legiron.toml gh -R org/repo pr merge 42',
    },
    run: {
      label: 'supervised run with policy, notifications, or opt-in --isolate',
      code: 'legiron run --policy ./legiron.toml --notify claude\n# Opt-in Linux bubblewrap isolation (blocks direct network egress):\nlegiron run --isolate --policy ./legiron.toml claude',
    },
    review: {
      label: 'read-only run inspection, post-run review, and safe pruning',
      code: 'legiron runs list\nlegiron runs show latest\nlegiron runs tail latest --follow\nlegiron runs prune --older-than 30d --keep 10 --dry-run',
    },
  };

  const qsLabel = document.getElementById('qs-label');
  const qsCode = document.getElementById('qs-code');
  const qsCopy = document.getElementById('qs-copy');
  let activeTabKey = 'install';

  document.querySelectorAll('.tab').forEach((tab) => {
    tab.addEventListener('click', () => {
      const k = tab.getAttribute('data-tab');
      activeTabKey = k;
      document.querySelectorAll('.tab').forEach((t) => {
        const active = t === tab;
        t.classList.toggle('is-active', active);
        t.setAttribute('aria-selected', String(active));
      });
      qsLabel.textContent = qsSnippets[k].label;
      qsCode.textContent = qsSnippets[k].code;
    });
  });

  qsCopy.addEventListener('click', () => copyText(qsSnippets[activeTabKey].code));

  /* ── 9. Policy Rule Precedence Highlighter ────────────────── */
  document.querySelectorAll('.prec-pill').forEach((pill) => {
    pill.addEventListener('click', () => {
      const rule = pill.getAttribute('data-rule');
      document.querySelectorAll('.prec-pill').forEach((p) => {
        p.classList.toggle('is-active', p === pill);
      });
      document.querySelectorAll('.t-line').forEach((line) => {
        line.classList.toggle('is-hl', line.getAttribute('data-rule-line') === rule);
      });
    });
  });
})();
