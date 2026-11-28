// ── Error boundary ────────────────────────────────────────────────────
//
// S7 P8. The React migration raised the blast radius of a render error and
// nothing was added to contain it. Pre-React, a JS error broke one widget,
// because each widget was its own `getElementById(...).textContent = …` and
// the next line ran regardless. Post-React, an unhandled error during render
// unmounts the *whole tree* — React's documented behaviour since 16 — so a
// throw inside the detail panel blanks the discovery map, the device table and
// the panel together, and the operator loses the scan they were reading.
//
// This is not hypothetical. It has already happened twice, and both incidents
// are recorded in the code that fixed them: App.jsx's `selectedRef` note ("the
// loop React reports as error #185, and it took the whole tree down on the
// first node click before this ref existed") and FindingsTab's `reported` ref
// (the same #185, same outcome). Those two *specific* loops are fixed. The
// *class* of failure — any render error anywhere in the panel subtree — was
// still open until this component.
//
// **Class, not hook.** There is no hook equivalent: `getDerivedStateFromError`
// and `componentDidCatch` are only available on a class, and React has shipped
// no functional replacement. This file being the codebase's one class
// component is a constraint of the framework, not a style inconsistency.
//
// **What it does NOT catch**, stated plainly so nobody reads this as a blanket
// safety net — React boundaries only see errors thrown during render, in
// lifecycle methods, and in constructors below them. Outside that:
//   - event handlers (a throw in an onClick)
//   - async work: `setTimeout`, and rejected promises in a `fetch` chain
//   - errors thrown by the boundary's own render
// FindingsTab's loader is the async case that matters here, and it already
// handles its own failure: `load()` wraps the fetch in try/catch and renders an
// error row rather than throwing. That is the correct place for it — a fetch
// failure is a normal, expected condition (the server is down, the device is
// gone) and belongs in that component's own state, not in a crash path. The
// boundary is for the abnormal case: a bug in our rendering code.
import { Component } from 'react';

export class ErrorBoundary extends Component {
  constructor(props) {
    super(props);
    this.state = { failed: false };
    this.retry = this.retry.bind(this);
  }

  static getDerivedStateFromError() {
    // The error object itself is deliberately not put in state. The fallback
    // does not render it — see the honesty note in `render` — and holding it
    // would only invite a later edit to start showing a raw stack to an
    // operator who cannot act on it.
    return { failed: true };
  }

  componentDidCatch(error, info) {
    // The console is where this belongs: a developer opening devtools after a
    // report of "the panel broke" gets the component stack that names the
    // culprit, and the operator is not shown a stack trace they cannot use.
    // Deliberately not sent anywhere — Argus is offline-first and does not
    // phone home, and a crash reporter would be the first thing that did.
    console.error(`[argus] ${this.props.label || 'component'} failed to render`, error, info);
  }

  // Clearing the flag re-mounts the subtree and lets it render again. Worth
  // offering because the failures this has actually seen were state-dependent
  // (a loop that needed one particular device to trigger), not permanent — so
  // a retry after closing and reopening a different host genuinely recovers.
  // If the cause is still there the boundary simply catches again, which costs
  // one render and leaves the user exactly where they were.
  retry() {
    this.setState({ failed: false });
  }

  render() {
    if (!this.state.failed) return this.props.children;

    // Honesty-first: the fallback must say the panel FAILED. An empty panel
    // would read as "this host has no details", which is a claim about the
    // network — the opposite of what happened, and the kind of silent
    // degradation the project's honesty rule exists to forbid. It also names
    // what is still working, because "something broke" without a scope leaves
    // the operator wondering whether their scan results are trustworthy.
    //
    // Amber (`--warning`), not red. Red is this app's severity colour for
    // security findings; painting a rendering bug in it would make Argus look
    // like it found something on the network. The failure is in our software,
    // not in the host being examined.
    const fallback = (
      <div className="detail-error" role="alert" id={this.props.id}>
        <div className="detail-error-icon" aria-hidden="true">
          <i className="bi bi-exclamation-triangle" />
        </div>
        <p className="detail-error-title">
          {this.props.title || 'This panel failed to load'}
        </p>
        <p className="detail-error-body">
          {this.props.detail}
          {this.props.detail ? ' ' : ''}
          <strong>{this.props.reassure || 'The map and your scan are unaffected.'}</strong>
        </p>
        <button type="button" className="detail-error-retry"
                id={this.props.retryId} onClick={this.retry}>
          <i className="bi bi-arrow-clockwise" />Retry
        </button>
      </div>
    );

    // The crashed subtree took its own outer element down with it, and for the
    // detail panel that element is what positions the thing: `.topo-detail` is
    // `position:absolute` and parks itself off-canvas until `.open` is added,
    // so a bare fallback would land in the page flow with no frame around it —
    // the message would be right and the placement wrong. `wrapperClassName`
    // lets the caller re-supply the shell the child would have rendered.
    // Omitted for the graph, whose `.argus-graph-root` parent is the shell's
    // own element and survives the crash.
    return this.props.wrapperClassName
      ? <div className={this.props.wrapperClassName}>{fallback}</div>
      : fallback;
  }
}
