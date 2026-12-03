//! Step 5 — Mandatory 5-stage dependency-safe action ordering and `DiffPlan`
//! finalization (`docs/SPEC.md` §6.7).
//!
//! 1. `PreReplaceDelete` & grouped `ReplaceSubtree + Copy/CreateSymlink` (consecutively)
//! 2. Dependency-resolved `CreateDir` & `Move` (Kahn topological sort, `O(N * depth)`)
//! 3. `Copy` & `CreateSymlink` (non-Stage-1 transfers)
//! 4. `Delete` (Files & Symlinks)
//! 5. `Delete` (Directories, deepest path first)
//! 6. Metadata-only baseline actions (`RecordBaselineOnly`, `RefreshFileIdOnly`, `ForgetBaseline`)

use std::cmp::Reverse;
use std::collections::{BTreeSet, HashMap};

use sumsync_model::{
    Action, Conflict, DecisionReason, DiffPlan, EntryKind, PathDecision, RelPath, Side,
};

use crate::state::{
    OpId, PlannerState, action_target_side, hash_alg_from_ord, side_from_ord, side_ord,
};

/// Orders all surviving actions into the mandatory 5-stage schedule and finalizes `DiffPlan`.
pub(crate) fn finalize_plan(state: PlannerState<'_>) -> DiffPlan {
    let ordered_op_ids = order_actions(&state);

    let mut actions = Vec::with_capacity(ordered_op_ids.len());
    let mut op_id_to_index: HashMap<OpId, usize> = HashMap::with_capacity(ordered_op_ids.len());

    let mut ops = state.ops;
    for op_id in ordered_op_ids {
        if let Some(action) = ops.remove(&op_id) {
            let final_idx = actions.len();
            op_id_to_index.insert(op_id, final_idx);
            actions.push(action);
        }
    }

    let mut unchanged_count = 0usize;
    let mut decisions = Vec::new();
    let mut conflicts: Vec<Conflict> = Vec::new();

    for (_, mut rec) in state.records {
        let mut action_indices: Vec<usize> = rec
            .op_ids
            .iter()
            .filter_map(|op_id| op_id_to_index.get(op_id).copied())
            .collect();
        action_indices.sort_unstable();
        action_indices.dedup();

        rec.issue_indices.sort_unstable();
        rec.issue_indices.dedup();

        if let Some(conflict) = &rec.conflict {
            conflicts.push(conflict.clone());
        }

        let is_plain_unchanged = rec.reason == DecisionReason::UnchangedBothSides
            && action_indices.is_empty()
            && rec.conflict.is_none()
            && rec.issue_indices.is_empty();

        if is_plain_unchanged {
            unchanged_count += 1;
            if !state.verbose_decisions {
                continue;
            }
        }

        decisions.push(PathDecision {
            path: rec.path,
            reason: rec.reason,
            action_indices,
            conflict: rec.conflict,
            issue_indices: rec.issue_indices,
        });
    }

    let hash_requests = state
        .hash_requests
        .into_iter()
        .map(|(path, side_o, alg_o)| (side_from_ord(side_o), path, hash_alg_from_ord(alg_o)))
        .collect();

    DiffPlan {
        actions,
        hash_requests,
        conflicts,
        issues: state.issues,
        safety_violations: state.safety_violations,
        unchanged_count,
        decisions,
    }
}

fn order_actions(state: &PlannerState<'_>) -> Vec<OpId> {
    // Identify Stage 1 paired follow-up ops (Copy/CreateSymlink sharing an action_group_id
    // with a Stage 1 ReplaceSubtree or PreReplaceDelete).
    let mut stage1_roots_by_group: HashMap<&str, OpId> = HashMap::new();
    for (&op_id, action) in &state.ops {
        match action {
            Action::ReplaceSubtree {
                action_group_id, ..
            } => {
                stage1_roots_by_group.insert(action_group_id.as_str(), op_id);
            }
            Action::Delete {
                pre_replace: true,
                action_group_id: Some(gid),
                ..
            } => {
                stage1_roots_by_group.insert(gid.as_str(), op_id);
            }
            _ => {}
        }
    }

    let mut stage1_followups: HashMap<OpId, Vec<OpId>> = HashMap::new();
    let mut consumed_stage1_followups: BTreeSet<OpId> = BTreeSet::new();
    for (&op_id, action) in &state.ops {
        if matches!(action, Action::Copy { .. } | Action::CreateSymlink { .. }) {
            if let Some(gid) = action.action_group_id() {
                if let Some(&root_op_id) = stage1_roots_by_group.get(gid) {
                    stage1_followups.entry(root_op_id).or_default().push(op_id);
                    consumed_stage1_followups.insert(op_id);
                }
            }
        }
    }

    let mut stage1_roots: Vec<OpId> = Vec::new();
    let mut stage2_left: Vec<OpId> = Vec::new();
    let mut stage2_right: Vec<OpId> = Vec::new();
    let mut stage3_ops: Vec<OpId> = Vec::new();
    let mut stage4_ops: Vec<OpId> = Vec::new();
    let mut stage5_ops: Vec<OpId> = Vec::new();
    let mut baseline_ops: Vec<OpId> = Vec::new();

    for (&op_id, action) in &state.ops {
        if consumed_stage1_followups.contains(&op_id) {
            continue;
        }
        match action {
            Action::ReplaceSubtree { .. }
            | Action::Delete {
                pre_replace: true, ..
            } => stage1_roots.push(op_id),
            Action::CreateDir { side, .. } | Action::Move { side, .. } => match side {
                Side::Left => stage2_left.push(op_id),
                Side::Right => stage2_right.push(op_id),
            },
            Action::Copy { .. } | Action::CreateSymlink { .. } => stage3_ops.push(op_id),
            Action::Delete {
                kind: EntryKind::File | EntryKind::Symlink,
                pre_replace: false,
                ..
            } => stage4_ops.push(op_id),
            Action::Delete {
                kind: EntryKind::Directory,
                pre_replace: false,
                ..
            } => stage5_ops.push(op_id),
            Action::RecordBaselineOnly { .. }
            | Action::RefreshFileIdOnly { .. }
            | Action::ForgetBaseline { .. } => baseline_ops.push(op_id),
        }
    }

    let mut ordered = Vec::with_capacity(state.ops.len());

    // Stage 1: PreReplaceDelete & Grouped ReplaceSubtree + Copy/CreateSymlink (consecutively).
    stage1_roots.sort_by(|a, b| compare_stage_op(state, *a, *b));
    for root_id in stage1_roots {
        ordered.push(root_id);
        if let Some(mut fups) = stage1_followups.remove(&root_id) {
            fups.sort_by(|a, b| compare_stage_op(state, *a, *b));
            ordered.extend(fups);
        }
    }

    // Stage 2: Dependency-Resolved CreateDir & Move (per side, O(N * depth) Kahn sort).
    ordered.extend(topo_sort_stage2(state, Side::Left, &stage2_left));
    ordered.extend(topo_sort_stage2(state, Side::Right, &stage2_right));

    // Stage 3: Copy & CreateSymlink (non-Stage-1).
    stage3_ops.sort_by(|a, b| compare_stage_op(state, *a, *b));
    ordered.extend(stage3_ops);

    // Stage 4: Delete (Files & Symlinks).
    stage4_ops.sort_by(|a, b| compare_stage_op(state, *a, *b));
    ordered.extend(stage4_ops);

    // Stage 5: Delete (Directories, deepest path first).
    stage5_ops.sort_by(|a, b| {
        let act_a = &state.ops[a];
        let act_b = &state.ops[b];
        Reverse(act_a.primary_path().depth())
            .cmp(&Reverse(act_b.primary_path().depth()))
            .then_with(|| compare_stage_op(state, *a, *b))
    });
    ordered.extend(stage5_ops);

    // Baseline-only metadata ops.
    baseline_ops.sort_by(|a, b| {
        state.ops[a]
            .primary_path()
            .cmp(state.ops[b].primary_path())
            .then_with(|| a.cmp(b))
    });
    ordered.extend(baseline_ops);

    ordered
}

fn compare_stage_op(state: &PlannerState<'_>, a: OpId, b: OpId) -> std::cmp::Ordering {
    let act_a = &state.ops[&a];
    let act_b = &state.ops[&b];
    let side_a = action_target_side(act_a).map_or(2, side_ord);
    let side_b = action_target_side(act_b).map_or(2, side_ord);
    side_a
        .cmp(&side_b)
        .then_with(|| act_a.primary_path().cmp(act_b.primary_path()))
        .then_with(|| a.cmp(&b))
}

/// Topologically orders Stage 2 (`CreateDir` & `Move`) operations on `side` in `O(N * depth)`
/// time using Kahn's algorithm with deterministic shallowest-first tie-breaking.
///
/// Dependencies enforced:
/// - `CreateDir(parent) -> CreateDir(child)` (shallowest-first)
/// - `CreateDir(dir) -> Move(from -> dir/...)` (target parent must exist first)
/// - `Move(from -> to, Dir) -> CreateDir(to/...)` and `Move(from -> to, Dir) -> Move(_ -> to/...)`
/// - `Move(from -> to) -> CreateDir(from)` (evacuate `from` before creating dir at `from`)
/// - `Move(B -> C) -> Move(A -> B)` (vacate `B` before moving `A` into `B`)
/// - `Move(dir/child -> elsewhere) -> Move(dir -> new_dir, Dir)` (move child out before moving parent)
/// - Case-folded equivalents of `from == target` on case-insensitive endpoints.
#[allow(clippy::too_many_lines)]
fn topo_sort_stage2(state: &PlannerState<'_>, side: Side, op_ids: &[OpId]) -> Vec<OpId> {
    let n = op_ids.len();
    if n <= 1 {
        return op_ids.to_vec();
    }

    let caps = state.caps(side);
    let case_insensitive = !caps.is_case_sensitive();

    let mut create_dir_by_path: HashMap<&RelPath, usize> = HashMap::new();
    let mut dir_move_to_by_path: HashMap<&RelPath, usize> = HashMap::new();
    let mut dir_move_from_by_path: HashMap<&RelPath, usize> = HashMap::new();
    let mut move_from_by_path: HashMap<&RelPath, Vec<usize>> = HashMap::new();
    let mut move_from_by_fold: HashMap<String, Vec<usize>> = HashMap::new();

    for (idx, &op_id) in op_ids.iter().enumerate() {
        match &state.ops[&op_id] {
            Action::CreateDir { path, .. } => {
                create_dir_by_path.insert(path, idx);
            }
            Action::Move { from, to, kind, .. } => {
                move_from_by_path.entry(from).or_default().push(idx);
                if case_insensitive {
                    move_from_by_fold
                        .entry(caps.case_fold(from))
                        .or_default()
                        .push(idx);
                }
                if *kind == EntryKind::Directory {
                    dir_move_to_by_path.insert(to, idx);
                    dir_move_from_by_path.insert(from, idx);
                }
            }
            _ => {}
        }
    }

    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut rev_adj: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut in_degree: Vec<usize> = vec![0; n];
    let mut edge_set: BTreeSet<(usize, usize)> = BTreeSet::new();

    let mut add_edge = |u: usize, v: usize| {
        if u != v && edge_set.insert((u, v)) {
            adj[u].push(v);
            rev_adj[v].push(u);
            in_degree[v] += 1;
        }
    };

    for (idx, &op_id) in op_ids.iter().enumerate() {
        match &state.ops[&op_id] {
            Action::CreateDir { path, .. } => {
                for anc in path.ancestors() {
                    if let Some(&u) = create_dir_by_path.get(&anc) {
                        add_edge(u, idx);
                    }
                    if let Some(&u) = dir_move_to_by_path.get(&anc) {
                        add_edge(u, idx);
                    }
                    // Any Move evacuating an implicit ancestor path (or its case-folded
                    // equivalent on case-insensitive targets) must precede creating children.
                    if let Some(movers) = move_from_by_path.get(&anc) {
                        for &u in movers {
                            add_edge(u, idx);
                        }
                    }
                    if case_insensitive {
                        if let Some(movers) = move_from_by_fold.get(&caps.case_fold(&anc)) {
                            for &u in movers {
                                add_edge(u, idx);
                            }
                        }
                    }
                }
                // Any Move evacuating `path` (or its case-folded equivalent) must run first.
                if let Some(movers) = move_from_by_path.get(path) {
                    for &u in movers {
                        add_edge(u, idx);
                    }
                }
                if case_insensitive {
                    if let Some(movers) = move_from_by_fold.get(&caps.case_fold(path)) {
                        for &u in movers {
                            add_edge(u, idx);
                        }
                    }
                }
            }
            Action::Move { from, to, .. } => {
                for anc in to.ancestors() {
                    if let Some(&u) = create_dir_by_path.get(&anc) {
                        add_edge(u, idx);
                    }
                    if let Some(&u) = dir_move_to_by_path.get(&anc) {
                        add_edge(u, idx);
                    }
                    if let Some(movers) = move_from_by_path.get(&anc) {
                        for &u in movers {
                            add_edge(u, idx);
                        }
                    }
                    if case_insensitive {
                        if let Some(movers) = move_from_by_fold.get(&caps.case_fold(&anc)) {
                            for &u in movers {
                                add_edge(u, idx);
                            }
                        }
                    }
                }
                // Moving a child out of a directory must precede moving that parent directory.
                for anc in from.ancestors() {
                    if let Some(&v) = dir_move_from_by_path.get(&anc) {
                        add_edge(idx, v);
                    }
                }
                // Any Move evacuating `to` (chain `B -> C`, `A -> B`) must precede moving into `to`.
                if let Some(movers) = move_from_by_path.get(to) {
                    for &u in movers {
                        add_edge(u, idx);
                    }
                }
                if case_insensitive {
                    if let Some(movers) = move_from_by_fold.get(&caps.case_fold(to)) {
                        for &u in movers {
                            add_edge(u, idx);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    let priority_key = |idx: usize| -> (u8, usize, RelPath, OpId, usize) {
        let op_id = op_ids[idx];
        let action = &state.ops[&op_id];
        let kind_rank = match action {
            Action::CreateDir { .. } => 0,
            _ => 1,
        };
        let p = action.primary_path().clone();
        (kind_rank, p.depth(), p, op_id, idx)
    };

    let mut ready: BTreeSet<(u8, usize, RelPath, OpId, usize)> = BTreeSet::new();
    for (idx, &deg) in in_degree.iter().enumerate() {
        if deg == 0 {
            ready.insert(priority_key(idx));
        }
    }

    let mut result = Vec::with_capacity(n);
    let mut emitted = vec![false; n];

    while result.len() < n {
        if let Some(key) = ready.pop_first() {
            let u = key.4;
            if emitted[u] {
                continue;
            }
            emitted[u] = true;
            result.push(op_ids[u]);
            for &v in &adj[u] {
                if !emitted[v] {
                    in_degree[v] -= 1;
                    if in_degree[v] == 0 {
                        ready.insert(priority_key(v));
                    }
                }
            }
        } else {
            // Every remaining unemitted node has `in_degree > 0`, so walking backwards along
            // unemitted predecessors is guaranteed to find a genuine directed cycle (e.g. swap
            // cycle `A <-> B`), NEVER picking a downstream dependent (like `CreateDir("B/sub")`)
            // ahead of the cycle members it depends on.
            let start = (0..n)
                .filter(|&i| !emitted[i])
                .min_by_key(|&i| priority_key(i))
                .expect("result.len() < n guarantees an unemitted node");

            let mut seen_pos: HashMap<usize, usize> = HashMap::new();
            let mut trail: Vec<usize> = Vec::new();
            let mut cur = start;
            let cycle_start = loop {
                if let Some(&pos) = seen_pos.get(&cur) {
                    break pos;
                }
                seen_pos.insert(cur, trail.len());
                trail.push(cur);
                cur = rev_adj[cur]
                    .iter()
                    .copied()
                    .find(|&pred| !emitted[pred])
                    .expect("unemitted node with in_degree > 0 must have an unemitted predecessor");
            };

            let best = trail[cycle_start..]
                .iter()
                .copied()
                .min_by_key(|&i| priority_key(i))
                .expect("directed cycle is non-empty");

            emitted[best] = true;
            result.push(op_ids[best]);
            for &v in &adj[best] {
                if !emitted[v] {
                    in_degree[v] -= 1;
                    if in_degree[v] == 0 {
                        ready.insert(priority_key(v));
                    }
                }
            }
        }
    }

    result
}
