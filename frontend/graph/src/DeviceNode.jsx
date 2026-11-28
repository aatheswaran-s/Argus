// ── The custom node ───────────────────────────────────────────────────
//
// The glyph IS the node. There is no disc, ring, box or filled shape behind
// or around it — that constraint comes from Session 1 Phase E, where four
// separate shape-painters were removed on the user's instruction, and it is
// what `tests/audit_node_glyphs.py` pixel-asserts. Nothing in this component
// may introduce a background, a border, or a border-radius on the glyph box.
//
// The three signals those shapes used to carry (confidence / is-self /
// selected) are composited into the glyph's own corners by `nodeIconSvg`,
// which is the method the user chose in Session 2 Phase F.

import { memo } from 'react';
import { Handle, Position } from '@xyflow/react';
import { nodeIconSvg, normType, RISK_COLORS, elevationOf } from './icons.js';
import { NODE_SIZE } from './layouts.js';

function DeviceNodeInner({ data, selected }) {
  const d = data.device;
  const type = normType(d.device_type);
  const offline = !!data.quiet;

  // `currentColor`, not a hex. The stroke is resolved by CSS so that the
  // offline colour can be a theme token (`--graph-offline`) rather than a
  // literal — pale on a light page, dark on a dark one, both receding into the
  // background. Hardcoding "grey" here would make an offline node the
  // highest-contrast thing on the light theme, i.e. read as more alive than a
  // live one. See UI_GUIDELINES §2.1.
  //
  // The online colour is set inline below, because risk IS a fixed hex and is
  // the same in both themes; only the faded end needs the theme's help.
  const svg = nodeIconSvg(
    type,
    'currentColor',
    elevationOf(d),
    { confidence: d.confidence, isSelf: !!d.is_self, selected, offline },
  );

  // `quiet` (backend, passive.QUIET_WINDOW) and `stale` (absent from a live
  // snapshot) both dim; `dim` is the search-filter state. They are separate
  // classes rather than one because they answer different questions and the
  // page half toggles them independently.
  const cls = [
    'argus-node',
    offline ? 'argus-node--stale' : 'argus-node--live',
    data.dim ? 'argus-node--dim' : '',
    data.justAdded ? 'argus-node--just-added' : '',
    data.justResolved ? 'argus-node--just-resolved' : '',
  ].filter(Boolean).join(' ');

  return (
    <div
      className={cls}
      style={{
        width: NODE_SIZE,
        height: NODE_SIZE,
        // Online: the risk hue, which carries on both themes. Offline: left
        // unset so graph.css's `--graph-offline` base wins — an inline value
        // would beat the class rule and defeat the whole point of the token.
        ...(offline ? null : { color: RISK_COLORS[d.risk_level] || RISK_COLORS.none }),
      }}
    >
      {/* Edges attach here. Hidden, not absent: React Flow needs a handle to
          route an edge to, but a visible dot would be a shape on the node.

          S4 P5 — both handles are pulled onto the node's centre. React Flow
          anchors them at the top and bottom edges, so an edge to a device
          below the gateway started at that device's underside and had to climb
          back over it; with the straight edges this phase introduced (see
          toEdge) that would draw a line straight through the glyph. Centred,
          every spoke runs centre-to-centre — which is what makes the map read
          as a hub, and is also exactly what exportPng draws.

          The position has to be inline: React Flow sets `.react-flow__handle-
          top`'s offsets from its own stylesheet, and a class rule of ours
          would be relying on which sheet happens to load last. */}
      <Handle
        type="target" position={Position.Top} className="argus-handle"
        style={{ top: '50%', left: '50%', transform: 'translate(-50%, -50%)' }}
      />
      <Handle
        type="source" position={Position.Bottom} className="argus-handle"
        style={{ top: '50%', left: '50%', transform: 'translate(-50%, -50%)' }}
      />
      <span
        className="argus-node__glyph"
        // Trusted content: `svg` is built entirely from our own glyph tables
        // and colour constants. No network-derived string reaches it — the
        // label below, which does carry device data, goes through React's own
        // escaping as a text child.
        dangerouslySetInnerHTML={{ __html: svg }}
      />
      <div className="argus-node__label">{data.label}</div>
    </div>
  );
}

export const DeviceNode = memo(DeviceNodeInner);
