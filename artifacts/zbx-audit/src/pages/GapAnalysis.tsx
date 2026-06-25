import { modules, findings, metrics } from "@/data/auditData";

const criticalGaps = [
  {
    id: "GAP-01",
    title: "EVM CALL/CREATE Family Missing",
    category: "Virtual Machine",
    severity: "critical",
    file: "crates/zbx-evm/src/interpreter.rs",
    impact: "Non-trivial Solidity contracts cannot execute. CALL/DELEGATECALL/STATICCALL/CREATE/CREATE2 all unimplemented. Only basic arithmetic/storage opcodes work.",
    fix: "S32 workstreams W1–W6 in progress. ~3500 LOC, 16 days for full EVM compatibility.",
    blocker: true,
  },
  {
    id: "GAP-02",
    title: "ZK Verifier Returns true for Any Input",
    category: "Zero-Knowledge",
    severity: "critical",
    file: "crates/zbx-zk/src/verifier.rs:73-82",
    impact: "Groth16 and PLONK verifiers accept any proof unconditionally. ZK-rollup state transitions cannot be trusted — attacker can submit garbage and it will be accepted.",
    fix: "Replace stub with ark-groth16/bellman real pairing-based verification. ~2 weeks.",
    blocker: true,
  },
  {
    id: "GAP-03",
    title: "ZVM Has Zero Production Host Implementations",
    category: "Virtual Machine",
    severity: "critical",
    file: "crates/zbx-zvm/src/host.rs",
    impact: "ZBX-native VM cannot execute any contract in production. Only a MockZvmHost exists (uses SHA256 not keccak256). No real storage/state access wired.",
    fix: "Implement ProductionZvmHost with real trie access. ~1 week. Required for ZBX-native opcodes (0xC0–0xC9).",
    blocker: true,
  },
  {
    id: "GAP-04",
    title: "Cross-Chain Bridge Not Wired",
    category: "Bridge",
    severity: "critical",
    file: "crates/zbx-bridge/src/lib.rs",
    impact: "zbx-bridge has zero workspace consumers — the bridge crate is unreachable from the node binary. Additionally, 4 CRITICAL and 3 HIGH findings remain open inside the bridge code itself.",
    fix: "Fix all bridge CRITICALs first (SOL-OUT1, RUST-PROOF1, RELAY1/2), then wire to node. Do NOT activate bridge before all findings closed.",
    blocker: true,
  },
  {
    id: "GAP-05",
    title: "State Pruner Deletes Live Trie Nodes",
    category: "Storage",
    severity: "critical",
    file: "crates/zbx-pruner/src/state_pruner.rs:100-111",
    impact: "Global mark-and-sweep pruner has no ref-counting. It will delete trie nodes that are still referenced by live state. Enabling pruning corrupts chain state silently.",
    fix: "Implement ref-counted pruner with trie node reference tracking before enabling state pruning.",
    blocker: true,
  },
  {
    id: "GAP-06",
    title: "ZbxRouter addLiquidity/removeLiquidity are Stubs",
    category: "DeFi",
    severity: "critical",
    file: "contracts/ZbxRouter.sol:91,105",
    impact: "addLiquidity and removeLiquidity are TODO placeholders. Any user who calls these functions will permanently lose their deposited tokens with no recourse.",
    fix: "Implement real Uniswap V2-style AMM routing with slippage checks and deadline enforcement.",
    blocker: true,
  },
  {
    id: "GAP-07",
    title: "Bridge BSC Nonce Collision",
    category: "Bridge",
    severity: "critical",
    file: "contracts/ZbxBridge.sol (bridgeOut)",
    impact: "bridgeOut nonce includes only (user, counter), not chain_id. Same nonce on BSC and another chain enables cross-chain replay — production funds can be drained.",
    fix: "Include dst_chain_id in nonce computation. Re-audit all bridge direction pairs.",
    blocker: true,
  },
  {
    id: "GAP-08",
    title: "Duplicate Finality Mechanism",
    category: "Architecture",
    severity: "high",
    file: "crates/zbx-finality/",
    impact: "zbx-consensus implements full HotStuff BFT (wired, 2303 LoC). zbx-finality is a separate Casper-FFG orphan. Two finality systems cause auditor confusion and double the attack surface.",
    fix: "Delete zbx-finality or formally merge any unique logic into zbx-consensus. Must happen before mainnet.",
    blocker: false,
  },
  {
    id: "GAP-09",
    title: "f64 Floating-Point in Consensus Liveness",
    category: "Consensus",
    severity: "high",
    file: "crates/zbx-consensus/src/liveness.rs",
    impact: "Floating-point arithmetic in consensus liveness calculation. Different CPU/OS combinations can produce different float results for the same input, causing consensus splits between validators.",
    fix: "Replace all f64 with integer arithmetic (fixed-point or rational). No FP in any consensus-critical path.",
    blocker: false,
  },
  {
    id: "GAP-10",
    title: "ZusdPricePeg adjustPeg() is TODO No-Op",
    category: "Stablecoin",
    severity: "medium",
    file: "contracts/ZusdPricePeg.sol",
    impact: "The stablecoin peg mechanism is not implemented. ZUSD has no automated peg maintenance. Any depeg event cannot be corrected by the protocol.",
    fix: "Implement multi-oracle TWAP-based adjustPeg() with mint/burn authority and staleness checks.",
    blocker: false,
  },
];

const wiringGaps = modules
  .filter(m => m.status === "orphan" || m.status === "partial")
  .sort((a, b) => {
    const riskOrder: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3 };
    return riskOrder[a.riskLevel] - riskOrder[b.riskLevel];
  });

const severityColor: Record<string, string> = {
  critical: "border-red-500/30 bg-red-500/8",
  high: "border-orange-500/25 bg-orange-500/5",
  medium: "border-yellow-500/20 bg-yellow-500/5",
};
const severityBadge: Record<string, string> = {
  critical: "bg-red-500/15 text-red-400 border-red-500/30",
  high: "bg-orange-500/15 text-orange-400 border-orange-500/30",
  medium: "bg-yellow-500/15 text-yellow-400 border-yellow-500/30",
};
const riskDot: Record<string, string> = {
  critical: "bg-red-400",
  high: "bg-orange-400",
  medium: "bg-yellow-400",
  low: "bg-emerald-400",
};

export default function GapAnalysis() {
  const wiringPct = Math.round((metrics.wiredCrates / metrics.totalCrates) * 100);
  const closedPct = Math.round((metrics.closedFindings / metrics.totalFindings) * 100);
  const openCritical = findings.filter(f => f.severity === "CRITICAL" && f.status !== "CLOSED").length;

  return (
    <div className="p-6 max-w-screen-2xl mx-auto space-y-6">
      {/* Header */}
      <div>
        <h1 className="text-2xl font-bold text-foreground">Chain Gap Analysis</h1>
        <p className="text-sm text-muted-foreground mt-1">
          What's missing before ZBX Chain is production-ready — critical gaps, wiring holes, and architecture debt
        </p>
      </div>

      {/* Top-level summary */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
        {[
          { label: "Mainnet Blockers", value: criticalGaps.filter(g => g.blocker).length, color: "text-red-400 bg-red-500/10 border-red-500/25", sub: "Must fix before launch" },
          { label: "Orphan Crates", value: metrics.orphanCrates, color: "text-orange-400 bg-orange-500/10 border-orange-500/25", sub: `${100 - wiringPct}% code unreachable` },
          { label: "Open CRITICALs", value: openCritical, color: "text-red-400 bg-red-500/10 border-red-500/25", sub: "Unresolved critical findings" },
          { label: "Dev Days Needed", value: "92–125", color: "text-yellow-400 bg-yellow-500/10 border-yellow-500/25", sub: "7–10 calendar weeks (3 eng)" },
        ].map(s => (
          <div key={s.label} className={`border rounded-xl p-4 ${s.color}`}>
            <div className={`text-2xl font-bold ${s.color.split(" ")[0]}`}>{s.value}</div>
            <div className="text-sm font-medium text-foreground mt-0.5">{s.label}</div>
            <div className="text-xs text-muted-foreground mt-1">{s.sub}</div>
          </div>
        ))}
      </div>

      {/* Wiring gap visual */}
      <div className="bg-card border border-card-border rounded-xl p-5">
        <div className="flex items-center justify-between mb-3">
          <div className="text-sm font-semibold text-foreground">Crate Integration Gap</div>
          <div className="text-xs text-muted-foreground font-mono">{metrics.wiredCrates}/{metrics.totalCrates} wired ({wiringPct}%)</div>
        </div>
        <div className="h-4 bg-muted rounded-full overflow-hidden mb-3">
          <div
            className="h-full bg-gradient-to-r from-emerald-500 to-emerald-400 rounded-full transition-all"
            style={{ width: `${wiringPct}%` }}
          />
        </div>
        <div className="text-xs text-muted-foreground leading-relaxed">
          Only <span className="text-emerald-400 font-bold">{metrics.wiredCrates} of {metrics.totalCrates} crates</span> are directly imported by the node binary.
          The remaining <span className="text-red-400 font-bold">{metrics.orphanCrates} crates</span> contain real, production-grade implementations
          (EIP-1559 fee market, ERC-4337 bundler, 4-layer MEV protection, Chainlink-style oracle, Aave v2 lending pool)
          that are silently bypassed in production. The gap is <strong className="text-foreground">integration</strong>, not implementation.
        </div>
        {/* Mini wiring grid */}
        <div className="mt-4 flex flex-wrap gap-1">
          {modules.map(m => (
            <div
              key={m.name}
              title={`${m.name} (${m.status})`}
              className={`w-4 h-4 rounded-sm ${
                m.status === "wired" ? "bg-emerald-500/60" :
                m.status === "partial" ? "bg-amber-500/50" :
                "bg-red-500/20"
              }`}
            />
          ))}
        </div>
        <div className="flex items-center gap-4 mt-2 text-[10px] text-muted-foreground">
          <span><span className="inline-block w-2.5 h-2.5 rounded-sm bg-emerald-500/60 mr-1" />Wired ({metrics.wiredCrates})</span>
          <span><span className="inline-block w-2.5 h-2.5 rounded-sm bg-amber-500/50 mr-1" />Partial ({modules.filter(m => m.status === "partial").length})</span>
          <span><span className="inline-block w-2.5 h-2.5 rounded-sm bg-red-500/20 mr-1" />Orphan ({metrics.orphanCrates})</span>
        </div>
      </div>

      {/* Critical gaps list */}
      <div>
        <div className="text-base font-bold text-foreground mb-3">Critical & Major Gaps</div>
        <div className="space-y-3">
          {criticalGaps.map(gap => (
            <div key={gap.id} className={`border rounded-xl overflow-hidden ${severityColor[gap.severity]}`}>
              <div className="px-5 py-3 flex items-start justify-between gap-4">
                <div className="flex items-start gap-3">
                  <div className="flex flex-col items-center gap-1 flex-shrink-0 mt-0.5">
                    <span className="font-mono text-[10px] text-muted-foreground">{gap.id}</span>
                    {gap.blocker && (
                      <span className="text-[8px] font-mono font-bold bg-red-500/20 text-red-400 px-1 rounded">BLOCKER</span>
                    )}
                  </div>
                  <div>
                    <div className="flex items-center gap-2 flex-wrap mb-1">
                      <span className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold border ${severityBadge[gap.severity]}`}>
                        {gap.severity.toUpperCase()}
                      </span>
                      <span className="text-[10px] text-muted-foreground border border-border px-2 py-0.5 rounded">{gap.category}</span>
                    </div>
                    <div className="text-sm font-semibold text-foreground">{gap.title}</div>
                    <div className="text-[10px] font-mono text-primary/70 mt-0.5">{gap.file}</div>
                  </div>
                </div>
              </div>
              <div className="px-5 pb-4 grid grid-cols-1 md:grid-cols-2 gap-3">
                <div className="bg-card/50 rounded-lg p-3">
                  <div className="text-[10px] font-mono text-muted-foreground uppercase tracking-wider mb-1.5">Impact</div>
                  <div className="text-xs text-foreground/85 leading-relaxed">{gap.impact}</div>
                </div>
                <div className="bg-card/50 rounded-lg p-3">
                  <div className="text-[10px] font-mono text-muted-foreground uppercase tracking-wider mb-1.5">Fix Required</div>
                  <div className="text-xs text-foreground/85 leading-relaxed">{gap.fix}</div>
                </div>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Orphan crates table */}
      <div>
        <div className="text-base font-bold text-foreground mb-3">
          Orphan / Unwired Crates ({wiringGaps.length})
        </div>
        <div className="bg-card border border-card-border rounded-xl overflow-hidden">
          <div className="grid grid-cols-[180px_100px_80px_1fr] gap-3 px-4 py-2.5 border-b border-border bg-muted/30 text-[10px] font-mono text-muted-foreground uppercase tracking-wider">
            <span>Crate</span>
            <span>Bucket</span>
            <span>Risk</span>
            <span>What it contains (not yet reaching production)</span>
          </div>
          <div className="divide-y divide-border/50 max-h-96 overflow-y-auto">
            {wiringGaps.map(m => (
              <div key={m.name} className="grid grid-cols-[180px_100px_80px_1fr] gap-3 px-4 py-2.5 items-start">
                <div>
                  <div className="font-mono text-[11px] text-foreground">{m.name}</div>
                  <span className={`text-[9px] font-mono font-bold border rounded px-1 ${
                    m.status === "orphan"
                      ? "bg-red-500/10 text-red-400/80 border-red-500/20"
                      : "bg-amber-500/10 text-amber-400 border-amber-500/20"
                  }`}>{m.status}</span>
                </div>
                <span className="text-[10px] text-muted-foreground">{m.bucket}</span>
                <div className="flex items-center gap-1">
                  <div className={`w-1.5 h-1.5 rounded-full ${riskDot[m.riskLevel]}`} />
                  <span className={`text-[10px] capitalize ${
                    m.riskLevel === "critical" ? "text-red-400" :
                    m.riskLevel === "high" ? "text-orange-400" :
                    m.riskLevel === "medium" ? "text-yellow-400" : "text-emerald-400"
                  }`}>{m.riskLevel}</span>
                </div>
                <span className="text-[10px] text-muted-foreground leading-relaxed">{m.description}</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Architecture debt */}
      <div>
        <div className="text-base font-bold text-foreground mb-3">Architecture Debt</div>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {[
            {
              title: "3 VM Implementations",
              desc: "zbx-evm (EVM compat), zbx-zvm (ZBX-native), zbx-vm (generic) — all have overlapping but drifting opcode and precompile tables. Audit surface is 3×. Decision: Option C — keep EVM + ZVM, retire zbx-vm. ZVM dispatcher and production host still to build.",
              color: "border-orange-500/25",
              badge: "bg-orange-500/15 text-orange-400 border-orange-500/30",
              label: "DESIGN",
            },
            {
              title: "2 Finality Mechanisms",
              desc: "zbx-consensus (HotStuff BFT, wired, 2303 LoC) and zbx-finality (Casper-FFG style, orphan). Two competing finality crates create confusion, double the audit surface, and imply protocol ambiguity. zbx-finality must be deleted before mainnet.",
              color: "border-orange-500/25",
              badge: "bg-orange-500/15 text-orange-400 border-orange-500/30",
              label: "HIGH",
            },
            {
              title: "2 Parallel State Root Implementations",
              desc: "zbx-genesis and zbx-state both have independent MPT-based state root computations. One canonical implementation should exist in zbx-trie and be called from both paths. Currently they can drift if independently modified.",
              color: "border-yellow-500/20",
              badge: "bg-yellow-500/15 text-yellow-400 border-yellow-500/30",
              label: "MEDIUM",
            },
            {
              title: "Floating-Point in Consensus",
              desc: "liveness.rs uses f64 arithmetic in consensus-critical liveness calculation. Different validator hardware can produce different floating-point results for the same input (NaN propagation, rounding differences), causing non-deterministic consensus splits.",
              color: "border-orange-500/25",
              badge: "bg-orange-500/15 text-orange-400 border-orange-500/30",
              label: "HIGH",
            },
            {
              title: "4 Networking Crates",
              desc: "zbx-network (wired, libp2p Noise XX), zbx-net (QUIC partial), zbx-gossip (partial), zbx-p2p (removed). No clear ownership of transport layer. Must consolidate to one primary transport with clear sub-module boundaries.",
              color: "border-yellow-500/20",
              badge: "bg-yellow-500/15 text-yellow-400 border-yellow-500/30",
              label: "MEDIUM",
            },
            {
              title: "AI Precompile Non-Determinism",
              desc: "zbx-ai-precompile uses floating-point ML inference without enforced fixed-point encoding. Two validators running the same AI model on the same input can produce different outputs, causing consensus splits whenever the precompile is invoked.",
              color: "border-yellow-500/20",
              badge: "bg-yellow-500/15 text-yellow-400 border-yellow-500/30",
              label: "MEDIUM",
            },
          ].map(item => (
            <div key={item.title} className={`bg-card border rounded-xl p-4 ${item.color}`}>
              <div className="flex items-start gap-2 mb-2">
                <span className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold border flex-shrink-0 ${item.badge}`}>{item.label}</span>
                <div className="text-sm font-semibold text-foreground">{item.title}</div>
              </div>
              <p className="text-xs text-muted-foreground leading-relaxed">{item.desc}</p>
            </div>
          ))}
        </div>
      </div>

      {/* Resolution path */}
      <div className="bg-card border border-card-border rounded-xl p-5">
        <div className="text-sm font-semibold text-foreground mb-4">Resolution Path to Mainnet</div>
        <div className="space-y-2">
          {[
            { phase: "P0", weeks: "Weeks 1–3", focus: "Close all 7 mainnet blockers. No new features.", color: "text-red-400 bg-red-500/10 border-red-500/25" },
            { phase: "P1A", weeks: "Weeks 3–5", focus: "Wire EIP-1559, bundler, MEV, staking delegation, gossip fix, WASM.", color: "text-orange-400 bg-orange-500/10 border-orange-500/25" },
            { phase: "P1B", weeks: "Weeks 4–5", focus: "Delete zbx-finality, consolidate VMs, reduce to 2 networking crates.", color: "text-orange-400 bg-orange-500/10 border-orange-500/25" },
            { phase: "P2", weeks: "Weeks 5–7", focus: "Close all 19 DEFERRED findings. Fix AMM TWAP, equivocation check, ZusdPricePeg.", color: "text-yellow-400 bg-yellow-500/10 border-yellow-500/25" },
            { phase: "P3", weeks: "Weeks 6–8", focus: "Wire oracle/TWAP, lending pool, launchpad, MPC wallet, AI registry.", color: "text-yellow-400 bg-yellow-500/10 border-yellow-500/25" },
            { phase: "P4", weeks: "Weeks 8–10", focus: "30-day testnet soak, DR drills, mainnet activation plan.", color: "text-blue-400 bg-blue-500/10 border-blue-500/25" },
          ].map(p => (
            <div key={p.phase} className={`flex items-center gap-4 border rounded-lg px-4 py-2.5 ${p.color}`}>
              <div className={`font-mono font-bold text-sm w-8 flex-shrink-0 ${p.color.split(" ")[0]}`}>{p.phase}</div>
              <div className="text-[10px] text-muted-foreground w-20 flex-shrink-0 font-mono">{p.weeks}</div>
              <div className="text-xs text-foreground/85">{p.focus}</div>
            </div>
          ))}
        </div>
        <div className="mt-4 pt-4 border-t border-border text-xs text-muted-foreground">
          Total: <span className="text-foreground font-medium">33 tasks</span> across 6 phases ·
          <span className="text-foreground font-medium"> 92–125 dev-days</span> with 3 engineers ·
          <span className="text-foreground font-medium"> ~7–10 calendar weeks</span>
        </div>
      </div>
    </div>
  );
}
