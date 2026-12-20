-- Metric indexes no query uses. Every metric query filters on node_id, which idx_snapshots_node_cat_time
-- (node, category, time) and idx_snapshots_node_time (node, time) serve; both stay. Nothing filters on a JSON
-- key, a single value column, or category without the node. On one install the GIN index on data alone was
-- 326 MB with 0 scans.
--
-- Partitions are not changed here: the worker's hourly create_metric_partitions moves the old monthly
-- partitions and any DEFAULT rows into daily partitions, keeping every row newer than the retention.
DROP INDEX IF EXISTS idx_snapshots_category;
DROP INDEX IF EXISTS idx_snapshots_data_gin;
DROP INDEX IF EXISTS idx_snapshots_cpu_pct;
DROP INDEX IF EXISTS idx_snapshots_ram_used_mb;
DROP INDEX IF EXISTS idx_snapshots_load_avg;
DROP INDEX IF EXISTS idx_snapshots_swap_used_mb;
DROP INDEX IF EXISTS idx_snapshots_top_processes_gin;
DROP INDEX IF EXISTS idx_snapshots_source_category_time;
