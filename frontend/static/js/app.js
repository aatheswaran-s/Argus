/* Argus Dashboard — app.js */
(function () {
  'use strict';

  const sidebar    = document.getElementById('sidebar');
  const wrapper    = document.getElementById('mainWrapper');
  const toggleBtn  = document.getElementById('sidebarToggle');       // sidebar hamburger (desktop)
  const mobileBtn  = document.getElementById('sidebarToggleMobile'); // topbar hamburger (mobile)

  // ── Persist sidebar state ──────────────────────────────────────────
  // The COLLAPSED state is now the source of truth as a COOKIE, read by the
  // server so it can render the sidebar in its final state (see base.html /
  // app.py). That is what kills the load-time flash. This file only:
  //   • toggles the state live on click, and
  //   • rewrites the cookie so the NEXT page load's server render is correct.
  // We deliberately do NOT read the cookie to re-apply the collapsed class on
  // load — the server already rendered it, and re-applying here would reintroduce
  // a JS-driven state change after paint (the exact thing we removed).
  const COLLAPSED_KEY = 'argus_sidebar_collapsed';
  const MOBILE_BP = 768;
  // 1 year, path=/ so every route sees it. Lax is fine (same-site navigation).
  const COOKIE_MAXAGE = 60 * 60 * 24 * 365;

  function isMobile() {
    return window.innerWidth <= MOBILE_BP;
  }

  function setCollapsedCookie(collapsed) {
    document.cookie =
      COLLAPSED_KEY + '=' + (collapsed ? '1' : '0') +
      ';path=/;max-age=' + COOKIE_MAXAGE + ';samesite=lax';
  }

  // On mobile the sidebar is a slide-in overlay, never the collapsed rail, so we
  // strip the collapsed classes below the breakpoint and restore them (from the
  // cookie the server used) when resizing back to desktop. This does not run on
  // initial desktop load — the server-rendered classes already stand.
  let wasMobile = isMobile();
  function applySidebarState() {
    if (!sidebar || !wrapper) return;
    const mobile = isMobile();
    if (mobile) {
      sidebar.classList.remove('collapsed');
      wrapper.classList.remove('sidebar-collapsed');
    } else if (wasMobile) {
      // Crossed from mobile → desktop: restore the persisted collapsed state.
      const collapsed = /(?:^|;\s*)argus_sidebar_collapsed=1(?:;|$)/.test(document.cookie);
      sidebar.classList.toggle('collapsed', collapsed);
      wrapper.classList.toggle('sidebar-collapsed', collapsed);
    }
    wasMobile = mobile;
  }

  const backdrop = document.getElementById('sidebarBackdrop');

  function closeMobileSidebar() {
    sidebar && sidebar.classList.remove('mobile-open');
    backdrop && (backdrop.style.display = 'none');
  }

  function openMobileSidebar() {
    sidebar && sidebar.classList.add('mobile-open');
    backdrop && (backdrop.style.display = 'block');
  }

  // Desktop sidebar hamburger — collapses/expands the sidebar.
  // The width/margin transition is OFF by default (see app.css) and only lives
  // while `html.animate-sidebar` is set. We add it right before toggling so the
  // user's click animates smoothly, then remove it once the 220ms animation is
  // done — so nothing else (a load reflow, a resize) can ever ride that
  // transition. This is what kills the "flash on navigation" for good.
  if (toggleBtn) {
    toggleBtn.addEventListener('click', () => {
      const root = document.documentElement;
      root.classList.add('animate-sidebar');
      const nowCollapsed = !sidebar.classList.contains('collapsed');
      sidebar.classList.toggle('collapsed', nowCollapsed);
      wrapper.classList.toggle('sidebar-collapsed', nowCollapsed);
      // Cookie is the source of truth the server reads to render the next page
      // pre-collapsed (no flash). localStorage kept only for backward-compat.
      setCollapsedCookie(nowCollapsed);
      localStorage.setItem(COLLAPSED_KEY, nowCollapsed ? '1' : '0');
      // Remove the animation flag after the transition ends (with a timeout
      // fallback in case transitionend doesn't fire).
      const done = () => root.classList.remove('animate-sidebar');
      sidebar.addEventListener('transitionend', done, { once: true });
      setTimeout(done, 300);
    });
  }

  // Mobile topbar hamburger — opens/closes the slide-in sidebar
  if (mobileBtn) {
    mobileBtn.addEventListener('click', () => {
      sidebar.classList.contains('mobile-open') ? closeMobileSidebar() : openMobileSidebar();
    });
  }

  // Close sidebar on mobile when clicking backdrop or outside
  backdrop && backdrop.addEventListener('click', closeMobileSidebar);
  document.addEventListener('click', (e) => {
    if (!isMobile()) return;
    if (sidebar && sidebar.classList.contains('mobile-open')) {
      const clickedMobileBtn = mobileBtn && (e.target === mobileBtn || mobileBtn.contains(e.target));
      if (!sidebar.contains(e.target) && !clickedMobileBtn) {
        closeMobileSidebar();
      }
    }
  });

  // One-time migration: users who collapsed the sidebar BEFORE this cookie
  // existed have the state only in localStorage, so their first load renders
  // expanded (server saw no cookie). If localStorage says collapsed but no
  // cookie is set, seed the cookie now so every subsequent load is correct.
  // Self-healing and runs at most once per browser — not a per-load state fix.
  if (!/(?:^|;\s*)argus_sidebar_collapsed=/.test(document.cookie) &&
      localStorage.getItem(COLLAPSED_KEY) === '1') {
    setCollapsedCookie(true);
  }

  window.addEventListener('resize', applySidebarState);
  applySidebarState();

  // NOTE: the `preload` transition guard is released by the inline <head>
  // script in base.html on window `load`, NOT here. app.js loads after each
  // page's heavy scripts (Chart.js, the graph bundle), so removing `preload` here
  // raced their post-load reflow and let the sidebar animate. Do not re-add a
  // preload-removal in this file.

  // ── Theme toggle ───────────────────────────────────────────────────
  // Light → Dark → System, persisted in a cookie the SERVER reads so the next
  // page renders the right palette in its first byte (see app.py / base.html).
  // Same reasoning as the sidebar above: a theme applied by JS after load
  // means a white flash on every navigation, which on a dark theme is far more
  // obvious than the sidebar version of that bug ever was.
  //
  // As with the sidebar, this does NOT apply the theme on load — the server
  // already did. It only handles clicks and rewrites the cookie.
  // Light ⇄ Dark. "System" was removed in S7 P4 #7; base.html migrates anyone
  // still holding that cookie to whichever palette they were already seeing.
  const THEME_KEY   = 'argus_theme';
  const THEME_CYCLE = ['light', 'dark'];
  const THEME_LABEL = { light: 'Light', dark: 'Dark' };

  function currentTheme() {
    const t = document.documentElement.getAttribute('data-theme');
    return THEME_CYCLE.indexOf(t) === -1 ? 'light' : t;
  }

  /** True when `theme` paints dark. Both themes are concrete now. */
  function themeIsDark(theme) {
    return theme === 'dark';
  }

  function applyTheme(theme) {
    const root = document.documentElement;
    root.setAttribute('data-theme', theme);
    // Bootstrap's components read this attribute; a media query cannot set it.
    root.setAttribute('data-bs-theme', themeIsDark(theme) ? 'dark' : 'light');
    document.cookie =
      THEME_KEY + '=' + theme +
      ';path=/;max-age=' + COOKIE_MAXAGE + ';samesite=lax';

    const btn = document.getElementById('themeToggle');
    if (btn) btn.title = 'Theme: ' + THEME_LABEL[theme] + ' — click to change';

    // Anything drawing its own colours in JS (chart axes; the graph's PNG
    // export, which paints to a canvas) cannot see CSS tokens, so it gets told
    // explicitly. Fired on the document so a page script can listen without
    // app.js knowing it exists. The graph itself no longer needs this — S3 P7
    // replaced the Cytoscape canvas with DOM that follows the tokens.
    document.dispatchEvent(new CustomEvent('argus:themechange', {
      detail: { theme: theme, dark: themeIsDark(theme) },
    }));
  }

  const themeBtn = document.getElementById('themeToggle');
  if (themeBtn) {
    themeBtn.addEventListener('click', () => {
      const next = THEME_CYCLE[(THEME_CYCLE.indexOf(currentTheme()) + 1) % THEME_CYCLE.length];
      applyTheme(next);
    });
  }

  // The prefers-color-scheme listener that lived here is gone with "System"
  // (S7 P4 #7): the theme is now an explicit choice, so the OS flipping to dark
  // must NOT restyle a tab whose operator picked light.

  /** Is the UI painting dark right now? For JS-drawn colours. */
  window.ArgusTheme = { isDark: () => themeIsDark(currentTheme()) };

  // ── Auto-show toasts ───────────────────────────────────────────────
  document.querySelectorAll('.toast').forEach((el) => {
    if (typeof bootstrap !== 'undefined') {
      const t = bootstrap.Toast.getOrCreateInstance(el);
      t.show();
    }
  });

  // ── Relative time labels ───────────────────────────────────────────
  function relativeTime(isoStr) {
    try {
      const diff = Math.round((Date.now() - new Date(isoStr).getTime()) / 1000);
      if (diff < 60) return diff + 's ago';
      if (diff < 3600) return Math.round(diff / 60) + 'm ago';
      if (diff < 86400) return Math.round(diff / 3600) + 'h ago';
      return Math.round(diff / 86400) + 'd ago';
    } catch (_) {
      return '';
    }
  }

  document.querySelectorAll('[data-rel-time]').forEach((el) => {
    const rel = relativeTime(el.dataset.relTime);
    if (rel) el.title = el.textContent;
    if (rel) el.textContent = rel;
  });

  // ── Background jobs ────────────────────────────────────────────────
  // Scans and discoveries run in a server-side daemon thread that outlives the
  // page that started them. Two things were needed to make that usable:
  //
  //   1. A handle that survives navigation. The task id used to live only in a
  //      local JS variable, so leaving the page threw away the only way back to
  //      the job. It is now kept in sessionStorage (per tab, cleared when the
  //      browser session ends) and the page reattaches to it on load.
  //   2. Somewhere to see it from. The pill in the topbar polls the server for
  //      running jobs on every page and links back to the live view.
  //
  // The server keeps a replay buffer per task, so reattaching does not just
  // resume mid-stream — it replays what was missed first. See
  // backend/task_replay.py.
  const TASK_KEY_PREFIX = 'argus_task_';

  const ArgusTasks = {
    /** Remember the running job for `kind` ('scan' | 'network_discovery'). */
    remember(kind, taskId) {
      try { sessionStorage.setItem(TASK_KEY_PREFIX + kind, taskId); } catch (_) {}
    },
    /** The stored task id for `kind`, or null. */
    stored(kind) {
      try { return sessionStorage.getItem(TASK_KEY_PREFIX + kind); } catch (_) { return null; }
    },
    /** Drop the handle — job finished and was displayed, or the id is dead. */
    forget(kind) {
      try { sessionStorage.removeItem(TASK_KEY_PREFIX + kind); } catch (_) {}
    },
    /** ?task=<id> from the URL, set by the topbar pill's link. */
    fromUrl() {
      try { return new URLSearchParams(location.search).get('task'); } catch (_) { return null; }
    },
    /**
     * The task this page should attach to: an explicit ?task= wins over the
     * stored handle, so clicking the pill always lands on the job it named.
     */
    resolve(kind) {
      return this.fromUrl() || this.stored(kind);
    },
  };
  window.ArgusTasks = ArgusTasks;

  // ── Topbar running-job pill ────────────────────────────────────────
  (function taskPill() {
    const pill = document.getElementById('taskPill');
    if (!pill) return;

    const textEl = document.getElementById('taskPillText');
    const pctEl  = document.getElementById('taskPillPct');
    // Idle pages poll rarely; once something is running we tighten up so the
    // percentage actually moves. No polling at all while the tab is hidden.
    const IDLE_MS = 5000, BUSY_MS = 1500;
    let timer = null;

    function schedule(ms) {
      clearTimeout(timer);
      timer = setTimeout(poll, ms);
    }

    function hide() {
      pill.classList.add('d-none');
    }

    function show(task) {
      const isNetworkDiscovery = task.kind === 'network_discovery';
      // S2 G: a monitor is not progressing towards anything — it is watching.
      // The server sends pct = -1 rather than a fabricated number, and the pill
      // says "LIVE" plus a device count instead of a percentage that would
      // imply a completion that does not exist.
      if (task.monitor) {
        textEl.textContent = 'Monitoring ' + task.label;
        pctEl.textContent  = task.seen ? `LIVE · ${task.seen}` : 'LIVE';
      } else {
        textEl.textContent = (isNetworkDiscovery ? 'Discovering ' : 'Scanning ') + task.label;
        pctEl.textContent  = task.pct > 0 ? Math.round(task.pct) + '%' : '';
      }
      pill.href  = task.url;
      pill.title = task.monitor
        ? 'Return to this monitor'
        : 'Return to this ' + (isNetworkDiscovery ? 'discovery' : 'scan');
      pill.classList.remove('d-none');
    }

    async function poll() {
      if (document.hidden) { schedule(IDLE_MS); return; }
      try {
        const res  = await fetch('/api/tasks/active', { cache: 'no-store' });
        const data = await res.json();
        const tasks = data.tasks || [];
        if (tasks.length) {
          // Most recently started job is the one the user is thinking about.
          show(tasks[tasks.length - 1]);
          schedule(BUSY_MS);
        } else {
          hide();
          schedule(IDLE_MS);
        }
      } catch (_) {
        // Server down or restarting — say nothing rather than show a stale job.
        hide();
        schedule(IDLE_MS);
      }
    }

    // Catch up immediately when the tab comes back to the foreground.
    document.addEventListener('visibilitychange', () => {
      if (!document.hidden) schedule(0);
    });

    poll();
  })();

  /* ── Topbar search shortcut (S7 P5 #15) ─────────────────────────────
     The `/` hint in the search box has to actually do something. Guarded so
     it never steals a keystroke the operator meant for a field: typing `/` in
     a target box, a findings note or any editable region must insert a slash,
     not jump focus somewhere else. */
  (function () {
    const box = document.getElementById('topbarSearch');
    if (!box) return;

    // A page with its own search box owns `/` instead (the help page). Two
    // handlers on one key is a race decided by script order, and on a page
    // built around searching *it*, the topbar's scan search is the wrong
    // target. That page opts out by declaring the field it wants focused.
    const ownSearch = document.querySelector('[data-owns-slash-key]');
    if (ownSearch && ownSearch !== box) return;

    function isTyping(el) {
      if (!el) return false;
      if (el.isContentEditable) return true;
      const tag = el.tagName;
      return tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT';
    }

    document.addEventListener('keydown', (e) => {
      if (e.key === '/' && !isTyping(e.target) && !e.ctrlKey && !e.metaKey && !e.altKey) {
        e.preventDefault();
        box.focus();
        box.select();
        return;
      }
      // Escape gives the page back: a search box that traps focus is worse
      // than no shortcut at all.
      if (e.key === 'Escape' && document.activeElement === box) {
        box.blur();
      }
    });
  })();

  /* ── Export menu (S7 P5 #6) ─────────────────────────────────────────
     ONE implementation behind every export control in the app: the per-scan
     menu in a Scan History row, the one on Scan Detail, and the map export in
     the discovery toolbar. Before this, three surfaces each had their own
     markup and their own idea of which formats existed, which is how Scan
     Detail ended up offering CSV and nothing else.

     Driven entirely by data attributes so it works on markup that did not
     exist when this ran — Tabulator builds history rows long after load, and
     re-builds them on every sort, filter and page change. Hence a delegated
     document-level listener rather than per-button binding: there is nothing
     to re-bind because nothing was ever bound to a row.

         <div class="export-menu">
           <button data-export-toggle>…</button>
           <div class="export-menu-panel" hidden>…</div>
         </div>

     A menu item is either a plain <a href> (the scan formats, and the PDF
     report link — real navigations that the browser downloads on its own) or
     carries `data-export-action`, for the discovery formats which POST the
     on-screen map back to the server. The second kind dispatches an event and
     lets the page that owns the map answer it; this file deliberately knows
     nothing about node lists. */
  (function () {
    const OPEN = 'is-open';

    function close(menu) {
      menu.classList.remove(OPEN);
      const panel  = menu.querySelector('.export-menu-panel');
      const toggle = menu.querySelector('[data-export-toggle]');
      if (panel)  panel.hidden = true;
      if (toggle) toggle.setAttribute('aria-expanded', 'false');
    }

    function closeAll(except) {
      document.querySelectorAll('.export-menu.' + OPEN).forEach(m => {
        if (m !== except) close(m);
      });
    }

    function open(menu) {
      closeAll(menu);
      menu.classList.add(OPEN);
      const panel  = menu.querySelector('.export-menu-panel');
      const toggle = menu.querySelector('[data-export-toggle]');
      if (panel)  panel.hidden = false;
      if (toggle) toggle.setAttribute('aria-expanded', 'true');

      // Reposition only if the default placement does not fit. Measured rather
      // than assumed: it depends on the sidebar state, the window size and
      // which row was clicked.
      if (panel) {
        panel.classList.remove('is-flipped', 'is-above');

        // Horizontal: a history row's actions cell sits hard against the table
        // edge, so the right-aligned panel can leave the viewport on a narrow
        // window.
        if (panel.getBoundingClientRect().left < 8) panel.classList.add('is-flipped');

        // Vertical: the last row of a long table opens near the bottom of the
        // window, where a downward panel is half off-screen. Flipping it above
        // the button keeps every format reachable without scrolling.
        const box = panel.getBoundingClientRect();
        const room = window.innerHeight - box.bottom;
        if (room < 8 && box.height < box.top) panel.classList.add('is-above');
      }
    }

    document.addEventListener('click', (e) => {
      const toggle = e.target.closest('[data-export-toggle]');
      if (toggle) {
        e.preventDefault();
        e.stopPropagation();   // a history row is itself clickable
        const menu = toggle.closest('.export-menu');
        if (!menu) return;
        menu.classList.contains(OPEN) ? close(menu) : open(menu);
        return;
      }

      const item = e.target.closest('[data-export-action]');
      if (item) {
        e.preventDefault();
        const menu = item.closest('.export-menu');
        if (menu) close(menu);
        // The page owning the data decides how to produce it. Nothing here
        // knows what a discovery map is.
        document.dispatchEvent(new CustomEvent('argus:export', {
          detail: {
            action: item.getAttribute('data-export-action'),
            format: item.getAttribute('data-export-format') || '',
          },
        }));
        return;
      }

      // A click on a real link inside the panel (the scan formats) closes the
      // menu but is otherwise left alone — the browser handles the download.
      const link = e.target.closest('.export-menu-panel a[href]');
      if (link) { closeAll(); return; }

      closeAll();
    });

    // Escape closes and returns focus to the button that opened it, so a
    // keyboard user is not stranded at the end of the document.
    document.addEventListener('keydown', (e) => {
      if (e.key !== 'Escape') return;
      const menu = document.querySelector('.export-menu.' + OPEN);
      if (!menu) return;
      const toggle = menu.querySelector('[data-export-toggle]');
      close(menu);
      if (toggle) toggle.focus();
    });

    // Scrolling a table under an open menu would leave the panel behind,
    // pointing at a row that has moved.
    window.addEventListener('resize', () => closeAll());
  })();

  /* ── Project switcher (S8 P2) ───────────────────────────────────────
     The picker is a <details> element, so it already opens, closes and takes
     keyboard focus with no script. This adds only the two behaviours the
     element does not give for free — click-outside and Escape — which means a
     page whose JS failed still has a working switcher, just one that needs a
     second click on the summary to close. */
  (function () {
    const picker = document.getElementById('projectPicker');
    if (!picker) return;

    document.addEventListener('click', (e) => {
      if (!picker.open) return;
      if (picker.contains(e.target)) return;
      picker.open = false;
    });

    document.addEventListener('keydown', (e) => {
      if (e.key !== 'Escape' || !picker.open) return;
      picker.open = false;
      // Focus returns to the summary, so a keyboard user is not stranded in
      // the middle of the document with no idea where they are.
      const summary = picker.querySelector('summary');
      if (summary) summary.focus();
    });
  })();

  /* ── Server-rendered table: filter + sort (S8 P2, generalised in P4) ──
     Runs over rows already in the page rather than re-fetching, because these
     tables are server-rendered and complete. With JS off the page still lists
     every row — it just stops re-ordering them, which is the correct
     degradation for a control that only re-arranges what is already visible.

     Written once and used by both /projects and /hosts. The two pages differ
     only in which data-* attributes they filter on and whether they carry a
     pinned row, so those are parameters rather than a second copy — a forked
     comparator is how the blank-sorts-first bug documented below would come
     back on one page after being fixed on the other. */
  function initSortableTable(opts) {
    const toolbar = document.getElementById(opts.toolbar);
    if (!toolbar) return;

    const table = document.getElementById(opts.table);
    const cards = opts.cards ? document.getElementById(opts.cards) : null;
    if (!table && !cards) return;

    const filterInput = opts.filter ? document.getElementById(opts.filter) : null;
    const segButtons = toolbar.querySelectorAll('.seg button');
    const emptyNote = opts.empty ? document.getElementById(opts.empty) : null;

    // Rows the controls act on. `pinned` names a row that is in the table but
    // is not one of the things being listed (on /projects, "Unassigned"), so
    // it is excluded from filtering, sorting and the visible count.
    const pinned = opts.pinned || null;
    const rowSelector = pinned ? `tbody tr:not(.${pinned})` : 'tbody tr';

    // Table rows and cards are filtered by the same code — they carry the same
    // data-* attributes precisely so the two views cannot drift apart.
    const rows = () => Array.from(
      table ? table.querySelectorAll(rowSelector) : cards.querySelectorAll(opts.card)
    );

    // Which data-* attributes the text box searches, and which one the
    // segmented control matches.
    const textKeys = opts.textKeys || ['name'];
    const segKey = opts.segKey || 'status';

    let activeSeg = 'all';

    function applyFilters() {
      const text = (filterInput ? filterInput.value : '').trim().toLowerCase();
      let visible = 0;

      rows().forEach((row) => {
        const segOk = activeSeg === 'all' || row.dataset[segKey] === activeSeg;
        const textOk = !text
          || textKeys.some((k) => (row.dataset[k] || '').includes(text));
        const show = segOk && textOk;
        row.classList.toggle('d-none', !show);
        if (show) visible += 1;
      });

      // The pinned row is deliberately exempt from the segmented filter — it
      // has no value to match. It hides only when a text filter is active,
      // since it is then genuinely not part of what was asked for.
      if (table && pinned) {
        const row = table.querySelector(`tbody tr.${pinned}`);
        if (row) row.classList.toggle('d-none', Boolean(text));
      }

      // An empty table with no explanation reads as "you have nothing here",
      // which would be false — say that the filter is what emptied it.
      if (emptyNote) emptyNote.classList.toggle('d-none', visible > 0);
    }

    segButtons.forEach((btn) => {
      btn.addEventListener('click', () => {
        segButtons.forEach((b) => b.classList.remove('active'));
        btn.classList.add('active');
        activeSeg = btn.dataset[segKey] || btn.dataset.status || 'all';
        applyFilters();
      });
    });

    if (filterInput) {
      filterInput.addEventListener('input', applyFilters);
      // Escape clears rather than only blurring: the box is a filter, and
      // leaving a stale term in it hides rows the operator has stopped
      // filtering for.
      filterInput.addEventListener('keydown', (e) => {
        if (e.key !== 'Escape') return;
        filterInput.value = '';
        applyFilters();
      });
    }

    // A filter pre-applied server-side (e.g. /hosts?filter=findings) must also
    // be the state this controller starts in, or the first click on another
    // segment would filter against 'all' and briefly show rows the page was
    // asked not to show.
    const preset = toolbar.querySelector('.seg button.active');
    if (preset) activeSeg = preset.dataset[segKey] || preset.dataset.status || 'all';
    if (filterInput && filterInput.value) applyFilters();

    if (!table) return;

    /* Sorting reads data-* attributes, never the rendered cell text. A
       formatted date ("Aug 09, 2026 18:12") sorts alphabetically into
       nonsense — that exact bug is what S7 P2 #5 fixed on the scans page — so
       the comparator sees the raw ISO timestamp and the raw integer counts
       instead. */
    const tbody = table.querySelector('tbody');
    const headers = table.querySelectorAll('th .th-sort');

    headers.forEach((btn) => {
      btn.addEventListener('click', () => {
        const key = btn.dataset.sort;
        const numeric = btn.dataset.type === 'num';
        const th = btn.closest('th');
        const wasDesc = th.dataset.dir === 'desc';
        const dir = wasDesc ? 'asc' : 'desc';

        table.querySelectorAll('th').forEach((h) => {
          h.classList.remove('is-sorted');
          delete h.dataset.dir;
        });
        th.classList.add('is-sorted');
        th.dataset.dir = dir;

        const sorted = Array.from(tbody.querySelectorAll(rowSelector))
          .sort((a, b) => {
            const av = a.dataset[key] || '';
            const bv = b.dataset[key] || '';

            // A never-scanned project has an empty `data-activity`, and an
            // empty string sorts ABOVE every real timestamp once the
            // comparison is negated for descending — so "most recent first"
            // would lead with the projects that have never been touched.
            // Blanks are missing values, not small ones: they go last in
            // whichever direction is being asked for.
            // Returned WITHOUT the direction flip applied below. That is the
            // point: "last" means last in either direction, so negating this
            // for descending would send the blanks straight back to the top.
            if (av === '' || bv === '') {
              if (av === bv) return 0;
              return av === '' ? 1 : -1;
            }

            const cmp = numeric
              ? (Number(av) || 0) - (Number(bv) || 0)
              : av.localeCompare(bv);
            return dir === 'desc' ? -cmp : cmp;
          });

        sorted.forEach((row) => tbody.appendChild(row));

        // The pinned row is re-appended last every time. It is not one of the
        // things being listed, and letting it sort into the middle of the list
        // would imply it is.
        if (pinned) {
          const row = tbody.querySelector(`tr.${pinned}`);
          if (row) tbody.appendChild(row);
        }
      });
    });
  }

  // Projects page (S8 P2).
  initSortableTable({
    toolbar: 'projectsToolbar',
    table: 'projectsTable',
    cards: 'projectsCards',
    card: '.p-card',
    filter: 'projectFilter',
    empty: 'filterEmpty',
    pinned: 'unassigned',
    textKeys: ['name', 'client'],
    segKey: 'status',
  });

  // Hosts page (S8 P4). No pinned row and no card view: every row is a host,
  // and there is no "Unassigned" equivalent — a host with no project simply
  // does not appear under a project.
  initSortableTable({
    toolbar: 'hostsToolbar',
    table: 'hostsTable',
    filter: 'hostFilter',
    empty: 'hostsFilterEmpty',
    textKeys: ['host', 'vendor'],
    segKey: 'bucket',
  });

  // Findings page (S8 P5). The text box searches the CVE as well as the name
  // and host: an operator chasing a specific advisory pastes "CVE-2021-44228",
  // and a filter that only matched the finding's prose name would find nothing.
  initSortableTable({
    toolbar: 'findingsToolbar',
    table: 'findingsTable',
    filter: 'findingFilter',
    empty: 'findingsFilterEmpty',
    textKeys: ['name', 'host', 'cve', 'service'],
    segKey: 'bucket',
  });

  /* ── Projects page: the create/edit modal (S8 P2) ────────────────────
     One form serves both, so there is one set of fields to keep correct rather
     than two that can drift. The edit button carries the project's record in
     data-*, so opening it fills the form with no second request. */
  (function () {
    const modal = document.getElementById('projectModal');
    if (!modal) return;

    const form = document.getElementById('projectForm');
    const title = document.getElementById('projectModalTitle');
    const submit = document.getElementById('projectSubmit');
    const fields = {
      name: document.getElementById('projectName'),
      client: document.getElementById('projectClient'),
      status: document.getElementById('projectStatus'),
      colour: document.getElementById('projectColour'),
      notes: document.getElementById('projectNotes'),
    };

    function setCreateMode() {
      form.action = '/projects/create';
      title.textContent = 'New project';
      submit.textContent = 'Create project';
      fields.name.value = '';
      fields.client.value = '';
      fields.status.value = 'active';
      // The default the colour input was rendered with. Read from the markup
      // rather than repeated here, so the accent lives in one place.
      fields.colour.value = fields.colour.defaultValue || '#2563EB';
      fields.notes.value = '';
    }

    document.querySelectorAll('.js-edit-project').forEach((btn) => {
      btn.addEventListener('click', () => {
        const d = btn.dataset;
        form.action = '/projects/' + d.id + '/edit';
        title.textContent = 'Edit project';
        submit.textContent = 'Save changes';
        fields.name.value = d.name || '';
        fields.client.value = d.client || '';
        fields.status.value = d.status || 'active';
        // A project saved without a colour has an empty string here, which a
        // colour input rejects — fall back to the accent rather than leaving
        // the control showing black.
        fields.colour.value = d.colour || '#2563EB';
        fields.notes.value = d.notes || '';
      });
    });

    const newBtn = document.getElementById('newProjectBtn');
    if (newBtn) newBtn.addEventListener('click', setCreateMode);

    // Reset on close as well. Without this, opening Edit and then New would
    // show the previous project's values under a "New project" heading, and a
    // submit would create a duplicate of something the operator was editing.
    modal.addEventListener('hidden.bs.modal', setCreateMode);
  })();

  /* ── Command palette (S8 P6) ──────────────────────────────────────────
     Ctrl+K (Cmd+K on Mac) over three lists: the six static pages, every
     project, and the current project's hosts. Data comes from /api/palette,
     fetched once on first open and cached for the rest of the session — the
     lists change only if the operator edits a project or scans a new host,
     neither of which happens while this dialog is open, so refetching on
     every keystroke would just be latency with no payoff.

     Filtering and navigation happen entirely in the client over that cached
     list, the same "server sends everything once, JS only narrows what's
     already there" shape as initSortableTable above — there is no reason for
     a list this small (dozens of hosts, not thousands) to round-trip per
     keystroke. */
  (function () {
    const overlay = document.getElementById('cmdkOverlay');
    const trigger = document.getElementById('cmdkTrigger');
    if (!overlay || !trigger) return;

    const input   = document.getElementById('cmdkInput');
    const results = document.getElementById('cmdkResults');
    const empty   = document.getElementById('cmdkEmpty');

    let data = null;        // { pages, projects, hosts } from /api/palette
    let fetchPromise = null;
    let items = [];         // flattened, filtered, in display order
    let activeIndex = -1;
    let lastFocus = null;   // element to restore focus to on close

    function fetchData() {
      if (data) return Promise.resolve(data);
      if (fetchPromise) return fetchPromise;
      fetchPromise = fetch('/api/palette', { cache: 'no-store' })
        .then((r) => r.json())
        .then((json) => { data = json; return json; })
        .catch(() => ({ pages: [], projects: [], hosts: [] }));
      return fetchPromise;
    }

    function iconFor(kind) {
      if (kind === 'project') return null; // dot, not an icon — see render()
      if (kind === 'host') return 'bi-hdd-network';
      return 'bi-arrow-right';
    }

    /** Every entry as one flat, typed list — filtering doesn't care which
        group something came from, only display grouping does. */
    function allEntries() {
      if (!data) return [];
      const pages = data.pages.map((p) => ({ kind: 'page', label: p.label, hint: p.hint, url: p.url }));
      const projects = data.projects.map((p) => ({ kind: 'project', label: p.label, id: p.id, colour: p.colour }));
      const hosts = data.hosts.map((h) => ({ kind: 'host', label: h.label, url: h.url }));
      return pages.concat(projects, hosts);
    }

    function matches(entry, text) {
      return !text || entry.label.toLowerCase().indexOf(text) !== -1;
    }

    const GROUP_LABEL = { page: 'Pages', project: 'Projects', host: 'Hosts' };

    function render() {
      const text = input.value.trim().toLowerCase();
      items = allEntries().filter((e) => matches(e, text));

      results.textContent = '';
      let lastKind = null;

      items.forEach((entry, i) => {
        if (entry.kind !== lastKind) {
          const heading = document.createElement('div');
          heading.className = 'cmdk-group-heading';
          heading.textContent = GROUP_LABEL[entry.kind];
          results.appendChild(heading);
          lastKind = entry.kind;
        }

        const row = document.createElement('button');
        row.type = 'button';
        row.className = 'cmdk-item';
        row.id = 'cmdkItem' + i;
        row.setAttribute('role', 'option');
        row.dataset.index = String(i);

        if (entry.kind === 'project') {
          const dot = document.createElement('span');
          dot.className = 'dot';
          if (entry.colour) dot.style.background = entry.colour;
          row.appendChild(dot);
        } else {
          const icon = document.createElement('i');
          icon.className = 'bi ' + iconFor(entry.kind);
          icon.setAttribute('aria-hidden', 'true');
          row.appendChild(icon);
        }

        const label = document.createElement('span');
        label.textContent = entry.label;
        row.appendChild(label);

        if (entry.kind === 'page' && entry.hint) {
          const hint = document.createElement('span');
          hint.className = 'cmdk-item-hint';
          hint.textContent = entry.hint;
          row.appendChild(hint);
        }

        row.addEventListener('click', () => activate(i));
        row.addEventListener('mouseenter', () => setActive(i));
        results.appendChild(row);
      });

      empty.classList.toggle('d-none', items.length > 0);
      setActive(items.length ? 0 : -1);
    }

    function setActive(i) {
      const prev = results.querySelector('.cmdk-item.is-active');
      if (prev) prev.classList.remove('is-active');
      activeIndex = i;
      if (i < 0) { input.removeAttribute('aria-activedescendant'); return; }
      const row = document.getElementById('cmdkItem' + i);
      if (!row) return;
      row.classList.add('is-active');
      input.setAttribute('aria-activedescendant', row.id);
      row.scrollIntoView({ block: 'nearest' });
    }

    /** Projects have no detail page — selecting one switches the current
        project, the same POST the topbar switcher already uses, rather than
        navigating anywhere. Everything else is a plain link. */
    function activate(i) {
      const entry = items[i];
      if (!entry) return;

      if (entry.kind === 'project') {
        const form = document.createElement('form');
        form.method = 'post';
        form.action = '/projects/select';
        const idField = document.createElement('input');
        idField.type = 'hidden'; idField.name = 'project_id'; idField.value = String(entry.id);
        const nextField = document.createElement('input');
        nextField.type = 'hidden'; nextField.name = 'next'; nextField.value = location.pathname;
        form.appendChild(idField);
        form.appendChild(nextField);
        document.body.appendChild(form);
        form.submit();
        return;
      }

      location.href = entry.url;
    }

    function open() {
      lastFocus = document.activeElement;
      overlay.classList.remove('d-none');
      input.value = '';
      fetchData().then(render);
      // Focus after the class change so the input is actually visible/focusable.
      requestAnimationFrame(() => input.focus());
      document.addEventListener('keydown', onKeydown, true);
    }

    function close() {
      overlay.classList.add('d-none');
      document.removeEventListener('keydown', onKeydown, true);
      if (lastFocus && typeof lastFocus.focus === 'function') lastFocus.focus();
    }

    function onKeydown(e) {
      if (e.key === 'Escape') { e.preventDefault(); close(); return; }
      if (e.key === 'ArrowDown') { e.preventDefault(); setActive(Math.min(activeIndex + 1, items.length - 1)); return; }
      if (e.key === 'ArrowUp') { e.preventDefault(); setActive(Math.max(activeIndex - 1, 0)); return; }
      if (e.key === 'Enter') { e.preventDefault(); if (activeIndex >= 0) activate(activeIndex); return; }
      // Every other key (including plain letters) is left alone so it reaches
      // the text input normally — this listener exists only for the keys
      // above, not to intercept typing.
    }

    input.addEventListener('input', render);

    overlay.addEventListener('click', (e) => {
      if (e.target === overlay) close();
    });

    trigger.addEventListener('click', open);

    // Global shortcut. Ctrl+K (Cmd+K on Mac) fires even while typing in
    // another field — unlike the bare `/` search shortcut, a modifier key
    // combo is never a character the operator meant to type into that field,
    // so there is nothing to guard against here. preventDefault also stops
    // the browser's own "focus address bar" binding on the same combo.
    document.addEventListener('keydown', (e) => {
      if (!overlay.classList.contains('d-none')) return; // already open; onKeydown owns it
      const wantsK = e.key === 'k' || e.key === 'K';
      if (!wantsK || !(e.ctrlKey || e.metaKey)) return;
      e.preventDefault();
      open();
    });
  })();

})();
