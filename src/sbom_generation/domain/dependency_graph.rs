use super::PackageName;
use std::collections::{HashMap, HashSet, VecDeque};

/// Result of a bounded path search, distinguishing "no paths exist" from
/// "search was truncated before all paths could be explored".
#[derive(Debug, Clone)]
pub struct PathSearchResult {
    pub paths: Vec<Vec<PackageName>>,
    pub truncated: bool,
}

/// DependencyGraph aggregate representing the complete dependency structure
#[derive(Debug, Clone)]
pub struct DependencyGraph {
    direct_dependencies: Vec<PackageName>,
    /// direct_dep → flat list of all reachable transitives (used by resolution_analyzer for membership checks)
    transitive_dependencies: HashMap<PackageName, Vec<PackageName>>,
    /// pkg → immediate children for ALL packages (used by find_paths_to for BFS traversal)
    package_edges: HashMap<PackageName, Vec<PackageName>>,
}

impl DependencyGraph {
    /// Creates a new `DependencyGraph`.
    ///
    /// - `transitive_dependencies`: maps each direct dependency to a **flat list of all
    ///   reachable transitives** (used by [`ResolutionAnalyzer`] for membership checks).
    /// - `package_edges`: maps **every package** (excluding the project root) to its
    ///   **immediate children** (used by [`find_paths_to`] for multi-hop BFS traversal).
    pub fn new(
        direct_dependencies: Vec<PackageName>,
        transitive_dependencies: HashMap<PackageName, Vec<PackageName>>,
        package_edges: HashMap<PackageName, Vec<PackageName>>,
    ) -> Self {
        Self {
            direct_dependencies,
            transitive_dependencies,
            package_edges,
        }
    }

    pub fn direct_dependencies(&self) -> &[PackageName] {
        &self.direct_dependencies
    }

    pub fn transitive_dependencies(&self) -> &HashMap<PackageName, Vec<PackageName>> {
        &self.transitive_dependencies
    }

    pub fn direct_dependency_count(&self) -> usize {
        self.direct_dependencies.len()
    }

    pub fn transitive_dependency_count(&self) -> usize {
        self.transitive_dependencies.values().map(|v| v.len()).sum()
    }

    /// Returns the immediate children of `pkg` in the dependency graph, if any.
    ///
    /// `None` means no adjacency entry was recorded for `pkg` (a leaf, or a
    /// package not present in the graph) — it is not an error condition.
    pub fn children_of(&self, pkg: &PackageName) -> Option<&[PackageName]> {
        self.package_edges.get(pkg).map(|v| v.as_slice())
    }

    const MAX_PATHS: usize = 1000;
    const MAX_QUEUE_SIZE: usize = 100_000;

    /// Returns all paths from any direct dependency to `target`.
    /// Each path is ordered `[direct_dep, ..., target]`.
    /// Returns an empty Vec if `target` is itself a direct dependency (one-hop not shown).
    /// Uses BFS with per-path visited tracking to handle cyclic graphs safely.
    /// Stops after `MAX_PATHS` results or `MAX_QUEUE_SIZE` pending entries to bound
    /// both output size and memory on diamond-heavy graphs.
    pub fn find_paths_to(&self, target: &PackageName) -> PathSearchResult {
        let mut results: Vec<Vec<PackageName>> = Vec::new();
        let mut queue: VecDeque<(PackageName, Vec<PackageName>, HashSet<PackageName>)> =
            VecDeque::new();
        let mut truncated = false;

        for direct in &self.direct_dependencies {
            if direct == target {
                continue;
            }
            let path = vec![direct.clone()];
            let mut visited = HashSet::new();
            visited.insert(direct.clone());
            queue.push_back((direct.clone(), path, visited));
        }

        while let Some((current, path, visited)) = queue.pop_front() {
            if results.len() >= Self::MAX_PATHS || queue.len() >= Self::MAX_QUEUE_SIZE {
                truncated = true;
                break;
            }

            let Some(children) = self.package_edges.get(&current) else {
                continue;
            };

            for child in children {
                if visited.contains(child) {
                    continue;
                }
                let mut new_path = path.clone();
                new_path.push(child.clone());

                if child == target {
                    results.push(new_path);
                    if results.len() >= Self::MAX_PATHS {
                        truncated = true;
                        return PathSearchResult {
                            paths: results,
                            truncated,
                        };
                    }
                    continue;
                }

                let mut new_visited = visited.clone();
                new_visited.insert(child.clone());
                queue.push_back((child.clone(), new_path, new_visited));
            }
        }

        PathSearchResult {
            paths: results,
            truncated,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pkg(name: &str) -> PackageName {
        PackageName::new(name.to_string()).unwrap()
    }

    fn make_graph(direct: Vec<&str>, edges: Vec<(&str, Vec<&str>)>) -> DependencyGraph {
        let direct_deps = direct.into_iter().map(pkg).collect();
        let package_edges: HashMap<PackageName, Vec<PackageName>> = edges
            .into_iter()
            .map(|(parent, children)| (pkg(parent), children.into_iter().map(pkg).collect()))
            .collect();
        // These tests only exercise find_paths_to (BFS), so transitive_dependencies is unused.
        DependencyGraph::new(direct_deps, HashMap::new(), package_edges)
    }

    #[test]
    fn test_dependency_graph_new() {
        let direct_deps = vec![PackageName::new("pkg1".to_string()).unwrap()];
        let mut transitive = HashMap::new();
        transitive.insert(
            PackageName::new("pkg1".to_string()).unwrap(),
            vec![PackageName::new("pkg2".to_string()).unwrap()],
        );

        let graph = DependencyGraph::new(direct_deps, transitive, HashMap::new());

        assert_eq!(graph.direct_dependency_count(), 1);
        assert_eq!(graph.transitive_dependency_count(), 1);
    }

    #[test]
    fn test_dependency_graph_empty() {
        let graph = DependencyGraph::new(vec![], HashMap::new(), HashMap::new());

        assert_eq!(graph.direct_dependency_count(), 0);
        assert_eq!(graph.transitive_dependency_count(), 0);
    }

    #[test]
    fn test_children_of_returns_children() {
        let graph = make_graph(
            vec!["requests"],
            vec![("requests", vec!["urllib3", "certifi"])],
        );
        let children = graph.children_of(&pkg("requests")).unwrap();
        assert_eq!(children, &[pkg("urllib3"), pkg("certifi")]);
    }

    #[test]
    fn test_children_of_leaf_returns_none() {
        let graph = make_graph(vec!["requests"], vec![("requests", vec!["urllib3"])]);
        assert!(graph.children_of(&pkg("urllib3")).is_none());
    }

    #[test]
    fn test_children_of_absent_package_returns_none() {
        let graph = make_graph(vec!["requests"], vec![("requests", vec!["urllib3"])]);
        assert!(graph.children_of(&pkg("zzz")).is_none());
    }

    #[test]
    fn test_find_paths_to_simple_transitive() {
        let graph = make_graph(vec!["requests"], vec![("requests", vec!["urllib3"])]);
        let result = graph.find_paths_to(&pkg("urllib3"));
        assert_eq!(result.paths, vec![vec![pkg("requests"), pkg("urllib3")]]);
        assert!(!result.truncated);
    }

    #[test]
    fn test_find_paths_to_deep_chain() {
        let graph = make_graph(
            vec!["a"],
            vec![("a", vec!["b"]), ("b", vec!["c"]), ("c", vec!["d"])],
        );
        let result = graph.find_paths_to(&pkg("d"));
        assert_eq!(
            result.paths,
            vec![vec![pkg("a"), pkg("b"), pkg("c"), pkg("d")]]
        );
        assert!(!result.truncated);
    }

    #[test]
    fn test_find_paths_to_diamond() {
        let graph = make_graph(
            vec!["requests", "httpx"],
            vec![("requests", vec!["urllib3"]), ("httpx", vec!["urllib3"])],
        );
        let result = graph.find_paths_to(&pkg("urllib3"));
        assert_eq!(result.paths.len(), 2);
        assert!(result
            .paths
            .contains(&vec![pkg("requests"), pkg("urllib3")]));
        assert!(result.paths.contains(&vec![pkg("httpx"), pkg("urllib3")]));
        assert!(!result.truncated);
    }

    #[test]
    fn test_find_paths_to_direct_dep_returns_empty() {
        let graph = make_graph(vec!["requests"], vec![]);
        let result = graph.find_paths_to(&pkg("requests"));
        assert!(result.paths.is_empty());
        assert!(!result.truncated);
    }

    #[test]
    fn test_find_paths_to_direct_dep_reachable_via_other() {
        // "b" is direct dep AND reachable via "a" -> "b"
        let graph = make_graph(vec!["a", "b"], vec![("a", vec!["b"])]);
        let result = graph.find_paths_to(&pkg("b"));
        // trivial start from "b" is suppressed; multi-hop via "a" is returned
        assert_eq!(result.paths, vec![vec![pkg("a"), pkg("b")]]);
        assert!(!result.truncated);
    }

    #[test]
    fn test_find_paths_to_nonexistent_target() {
        let graph = make_graph(vec!["a"], vec![("a", vec!["b"])]);
        let result = graph.find_paths_to(&pkg("zzz"));
        assert!(result.paths.is_empty());
        assert!(!result.truncated);
    }

    #[test]
    fn test_find_paths_to_empty_graph() {
        let graph = make_graph(vec![], vec![]);
        let result = graph.find_paths_to(&pkg("anything"));
        assert!(result.paths.is_empty());
        assert!(!result.truncated);
    }

    #[test]
    fn test_find_paths_to_cycle_safe() {
        // a -> b -> a (cycle), a -> target
        let graph = make_graph(
            vec!["a"],
            vec![("a", vec!["b", "target"]), ("b", vec!["a"])],
        );
        let result = graph.find_paths_to(&pkg("target"));
        assert_eq!(result.paths, vec![vec![pkg("a"), pkg("target")]]);
        assert!(!result.truncated);
    }

    #[test]
    fn test_find_paths_to_multiple_intermediates() {
        // a -> b -> target, a -> c -> target
        let graph = make_graph(
            vec!["a"],
            vec![
                ("a", vec!["b", "c"]),
                ("b", vec!["target"]),
                ("c", vec!["target"]),
            ],
        );
        let result = graph.find_paths_to(&pkg("target"));
        assert_eq!(result.paths.len(), 2);
        assert!(result
            .paths
            .contains(&vec![pkg("a"), pkg("b"), pkg("target")]));
        assert!(result
            .paths
            .contains(&vec![pkg("a"), pkg("c"), pkg("target")]));
        assert!(!result.truncated);
    }

    #[test]
    fn test_find_paths_to_max_paths_truncation() {
        // Binary-branching diamond: each node at layer k connects to both nodes
        // at layer k+1. With 10 layers this gives 2^10 = 1024 paths > MAX_PATHS.
        let layers = 10;
        let nodes_per_layer = 2;
        let mut layer_names: Vec<Vec<String>> = Vec::new();

        // Layer 0 (direct dep)
        layer_names.push(vec!["root_a".to_string()]);

        for l in 1..=layers {
            let mut names = Vec::new();
            for n in 0..nodes_per_layer {
                names.push(format!("n{}_{}", l, n));
            }
            layer_names.push(names);
        }

        // Build edges: each node in layer k connects to ALL nodes in layer k+1
        // We need to collect owned strings for the edge list
        let mut owned_edges: Vec<(String, Vec<String>)> = Vec::new();
        for l in 0..layers {
            for parent_name in &layer_names[l] {
                let children: Vec<String> = layer_names[l + 1].clone();
                owned_edges.push((parent_name.clone(), children));
            }
        }
        // Last layer connects to target
        for name in &layer_names[layers] {
            owned_edges.push((name.clone(), vec!["target".to_string()]));
        }

        // Build the graph manually
        let direct_deps = vec![PackageName::new("root_a".to_string()).unwrap()];
        let mut package_edges = std::collections::HashMap::new();
        for (parent, children) in &owned_edges {
            let parent_pkg = PackageName::new(parent.clone()).unwrap();
            let child_pkgs: Vec<PackageName> = children
                .iter()
                .map(|c| PackageName::new(c.clone()).unwrap())
                .collect();
            package_edges
                .entry(parent_pkg)
                .or_insert_with(Vec::new)
                .extend(child_pkgs);
        }
        // Deduplicate children (each parent may appear multiple times)
        for children in package_edges.values_mut() {
            let mut seen = HashSet::new();
            children.retain(|c| seen.insert(c.clone()));
        }

        let graph =
            DependencyGraph::new(direct_deps, std::collections::HashMap::new(), package_edges);

        let result = graph.find_paths_to(&pkg("target"));
        assert!(
            result.truncated,
            "should be truncated when paths exceed MAX_PATHS (got {} paths)",
            result.paths.len()
        );
        assert_eq!(result.paths.len(), DependencyGraph::MAX_PATHS);
    }

    #[test]
    fn test_find_paths_to_queue_cap_truncation() {
        // Wide diamond: many nodes per layer, so the queue fills up before
        // MAX_PATHS complete paths are found. With 18 layers and 4 nodes per
        // layer, the queue grows as 4^depth which exceeds MAX_QUEUE_SIZE
        // (100,000) well before 1000 paths complete.
        let layers = 18;
        let nodes_per_layer = 4;
        let mut layer_names: Vec<Vec<String>> = Vec::new();

        layer_names.push(vec!["root".to_string()]);
        for l in 1..=layers {
            let mut names = Vec::new();
            for n in 0..nodes_per_layer {
                names.push(format!("q{}_{}", l, n));
            }
            layer_names.push(names);
        }

        let mut owned_edges: Vec<(String, Vec<String>)> = Vec::new();
        for l in 0..layers {
            for parent_name in &layer_names[l] {
                let children: Vec<String> = layer_names[l + 1].clone();
                owned_edges.push((parent_name.clone(), children));
            }
        }
        for name in &layer_names[layers] {
            owned_edges.push((name.clone(), vec!["target".to_string()]));
        }

        let direct_deps = vec![PackageName::new("root".to_string()).unwrap()];
        let mut package_edges = std::collections::HashMap::new();
        for (parent, children) in &owned_edges {
            let parent_pkg = PackageName::new(parent.clone()).unwrap();
            let child_pkgs: Vec<PackageName> = children
                .iter()
                .map(|c| PackageName::new(c.clone()).unwrap())
                .collect();
            package_edges
                .entry(parent_pkg)
                .or_insert_with(Vec::new)
                .extend(child_pkgs);
        }
        for children in package_edges.values_mut() {
            let mut seen = HashSet::new();
            children.retain(|c| seen.insert(c.clone()));
        }

        let graph =
            DependencyGraph::new(direct_deps, std::collections::HashMap::new(), package_edges);

        let result = graph.find_paths_to(&pkg("target"));
        assert!(
            result.truncated,
            "should be truncated when queue exceeds MAX_QUEUE_SIZE (got {} paths, queue hit cap)",
            result.paths.len()
        );
        // Queue-cap truncation happens before MAX_PATHS complete paths are found
        assert!(
            result.paths.len() < DependencyGraph::MAX_PATHS,
            "queue-cap should fire before MAX_PATHS ({}) complete paths; got {}",
            DependencyGraph::MAX_PATHS,
            result.paths.len()
        );
    }

    #[test]
    fn test_find_paths_to_target_appears_midpath() {
        // a -> target -> x  (BFS stops at target, does not continue to x)
        let graph = make_graph(
            vec!["a"],
            vec![("a", vec!["target"]), ("target", vec!["x"])],
        );
        let result = graph.find_paths_to(&pkg("target"));
        assert_eq!(result.paths, vec![vec![pkg("a"), pkg("target")]]);
        assert!(!result.truncated);
    }
}
