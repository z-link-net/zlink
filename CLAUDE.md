
<!-- graph-code skill -->
## Graph Code — Code Graph Intelligence

You have access to graph-code MCP tools for code structure analysis. Use them proactively when:

- Understanding call relationships ("who calls this?", "what does this call?")
- Impact analysis before changing code
- Exploring unfamiliar codebases
- Finding symbol definitions, callers, callees
- Understanding architecture and code communities

### Key Tools

| Tool | When to use |
|------|------------|
| `graph_search` | Find a symbol by name |
| `graph_context` | Build full context for a task/bug |
| `graph_callers` | Who calls this function? |
| `graph_callees` | What does this function call? |
| `graph_impact` | Blast radius of changing a symbol |
| `graph_compile_context` | Compile token-budgeted prompt context |
| `graph_trace_flow` | Trace execution flow from entry point |
| `graph_analyze_change` | Impact of changing multiple symbols |
| `graph_semantic_search` | Semantic search with ranking |
| `graph_detect_communities` | Find code community clusters |
| `rename_symbol` | Safe rename with impact analysis |
| `graph_complexity` | Code complexity metrics |
| `graph_visualize` | Generate DOT graph visualization |

### Workflow

1. **Index first**: `graph-code index /path/to/project` (one-time)
2. **Query**: Use MCP tools above to search, trace, analyze
3. **Re-index**: Run `graph-code index` again after significant changes

### CLI Fallback

```bash
graph-code search "MyClass"      # search
graph-code callers "my_func"     # callers
graph-code impact "my_func"      # impact analysis
graph-code stats                 # graph statistics
```
<!-- /graph-code skill -->
