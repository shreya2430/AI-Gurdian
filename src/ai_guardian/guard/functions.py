"""Function and setting lists for the SQL classifier (spec section 4.3).

- READ_FUNCTIONS: built-in functions that only compute or read. A SELECT that
  calls anything else counts as a write, because a function can change data.
- ESCAPE_FUNCTIONS and ESCAPE_PREFIXES: functions that reach outside the
  database, stop sessions, change server settings or run SQL hidden in a text
  argument. Calling one is destructive.
- SAFE_SETTINGS: session settings that change nothing about data or safety.
  Any other SET counts as a write.
"""

from __future__ import annotations

READ_FUNCTIONS: frozenset[str] = frozenset(
    """
    similar_to_escape like_escape overlaps is_normalized pg_collation_for xmlexists system_user
    count sum avg min max array_agg string_agg json_agg jsonb_agg json_object_agg
    jsonb_object_agg bool_and bool_or every bit_and bit_or bit_xor stddev stddev_pop
    stddev_samp variance var_pop var_samp corr covar_pop covar_samp regr_avgx regr_avgy
    regr_count regr_intercept regr_r2 regr_slope regr_sxx regr_sxy regr_syy
    percentile_cont percentile_disc mode range_agg range_intersect_agg xmlagg any_value
    row_number rank dense_rank percent_rank cume_dist ntile lag lead first_value
    last_value nth_value
    lower upper length char_length character_length octet_length bit_length substring
    substr trim btrim ltrim rtrim replace concat concat_ws split_part left right position
    strpos starts_with initcap lpad rpad repeat reverse format md5 sha224 sha256 sha384
    sha512 regexp_replace regexp_match regexp_matches regexp_split_to_array
    regexp_split_to_table regexp_count regexp_instr regexp_like regexp_substr translate
    quote_ident quote_literal quote_nullable to_hex encode decode convert_from convert_to
    string_to_array string_to_table array_to_string ascii chr overlay normalize unistr
    casefold parse_ident to_ascii
    now date_trunc date_part extract to_char to_date to_timestamp to_number age
    make_date make_time make_timestamp make_timestamptz make_interval justify_days
    justify_hours justify_interval clock_timestamp statement_timestamp
    transaction_timestamp timeofday timezone date_bin isfinite date_add date_subtract
    round floor ceil ceiling abs mod power pow sqrt cbrt ln log log10 exp sign trunc
    width_bucket random random_normal pi degrees radians div gcd lcm factorial scale
    min_scale trim_scale acos asin atan atan2 cos cot sin tan sinh cosh tanh
    json_build_object jsonb_build_object json_build_array jsonb_build_array to_json
    to_jsonb row_to_json array_to_json json_object jsonb_object jsonb_pretty
    json_extract_path json_extract_path_text jsonb_extract_path jsonb_extract_path_text
    json_array_length jsonb_array_length json_each json_each_text jsonb_each
    jsonb_each_text json_object_keys jsonb_object_keys json_array_elements
    json_array_elements_text jsonb_array_elements jsonb_array_elements_text json_typeof
    jsonb_typeof json_strip_nulls jsonb_strip_nulls jsonb_set jsonb_set_lax jsonb_insert
    jsonb_path_exists jsonb_path_match jsonb_path_query jsonb_path_query_array
    jsonb_path_query_first json_populate_record jsonb_populate_record
    json_populate_recordset jsonb_populate_recordset json_to_record jsonb_to_record
    json_to_recordset jsonb_to_recordset
    array_length array_lower array_upper array_ndims array_dims array_position
    array_positions array_remove array_replace array_append array_prepend array_cat
    array_fill array_reverse array_sort trim_array cardinality unnest generate_series
    generate_subscripts
    isempty lower_inc upper_inc lower_inf upper_inf range_merge int4range int8range
    numrange tsrange tstzrange daterange
    to_tsvector to_tsquery plainto_tsquery phraseto_tsquery websearch_to_tsquery ts_rank
    ts_rank_cd ts_headline setweight numnode querytree tsvector_to_array
    array_to_tsvector similarity word_similarity show_trgm
    host masklen network family broadcast abbrev inet_merge
    gen_random_uuid uuid_generate_v4 uuidv4 uuidv7 uuid_extract_timestamp
    uuid_extract_version
    num_nonnulls num_nulls currval lastval
    version current_setting current_database current_schema current_schemas
    pg_backend_pid pg_is_in_recovery pg_postmaster_start_time pg_conf_load_time
    inet_client_addr inet_client_port inet_server_addr inet_server_port pg_jit_available
    pg_blocking_pids pg_size_pretty pg_size_bytes pg_total_relation_size
    pg_relation_size pg_table_size pg_indexes_size pg_database_size pg_tablespace_size
    pg_column_size pg_column_compression
    has_any_column_privilege has_column_privilege has_database_privilege
    has_foreign_data_wrapper_privilege has_function_privilege has_language_privilege
    has_parameter_privilege has_schema_privilege has_sequence_privilege
    has_server_privilege has_table_privilege has_tablespace_privilege has_type_privilege
    pg_has_role
    pg_get_viewdef pg_get_functiondef pg_get_indexdef pg_get_constraintdef
    pg_get_triggerdef pg_get_ruledef pg_get_statisticsobjdef pg_get_partkeydef
    pg_get_function_arguments pg_get_function_identity_arguments
    pg_get_function_result pg_get_expr pg_get_serial_sequence pg_get_userbyid
    pg_get_keywords format_type obj_description col_description shobj_description
    pg_typeof to_regclass to_regtype to_regproc to_regprocedure to_regnamespace
    to_regrole to_regoper pg_table_is_visible pg_type_is_visible
    pg_function_is_visible pg_encoding_to_char pg_char_to_encoding pg_client_encoding
    pg_describe_object pg_identify_object pg_partition_tree pg_partition_root
    pg_partition_ancestors pg_options_to_table pg_tablespace_location
    pg_input_is_valid pg_input_error_info pg_current_wal_lsn pg_wal_lsn_diff
    pg_last_wal_receive_lsn pg_last_wal_replay_lsn pg_last_xact_replay_timestamp
    """.split()
)

ESCAPE_FUNCTIONS: frozenset[str] = frozenset(
    """
    pg_read_file pg_read_binary_file pg_ls_dir pg_stat_file lo_import lo_export
    lo_unlink lo_put dblink pg_terminate_backend pg_cancel_backend pg_reload_conf
    pg_rotate_logfile pg_promote set_config cursor_to_xml pg_drop_replication_slot
    """.split()
)

# Families: dblink_exec, pg_file_write, query_to_xml_and_xmlschema, pg_ls_logdir...
ESCAPE_PREFIXES: tuple[str, ...] = ("dblink", "pg_file_", "query_to_xml", "cursor_to_xml", "pg_ls_")

SAFE_SETTINGS: frozenset[str] = frozenset(
    """
    statement_timeout lock_timeout idle_in_transaction_session_timeout
    idle_session_timeout transaction_timeout timezone datestyle intervalstyle
    application_name client_encoding client_min_messages work_mem maintenance_work_mem
    extra_float_digits bytea_output jit enable_seqscan enable_indexscan
    enable_indexonlyscan enable_bitmapscan enable_hashjoin enable_mergejoin
    enable_nestloop enable_sort enable_hashagg enable_material enable_memoize
    enable_partitionwise_join enable_partitionwise_aggregate random_page_cost
    seq_page_cost effective_cache_size max_parallel_workers_per_gather plan_cache_mode
    geqo lc_messages lc_monetary lc_numeric lc_time
    """.split()
)

_ESCAPE_EFFECTS: tuple[tuple[str, str], ...] = (
    ("pg_read_file", "reads files on the database server"),
    ("pg_read_binary_file", "reads files on the database server"),
    ("pg_stat_file", "reads file details on the database server"),
    ("pg_ls_", "lists folders on the database server"),
    ("lo_import", "reads a file on the database server into the database"),
    ("lo_export", "writes a file on the database server"),
    ("lo_unlink", "deletes a large object"),
    ("lo_put", "overwrites part of a large object"),
    ("dblink", "runs SQL on another database, out of AI Guardian's sight"),
    ("pg_terminate_backend", "ends other database sessions"),
    ("pg_cancel_backend", "cancels other sessions' queries"),
    ("pg_reload_conf", "reloads the server configuration"),
    ("pg_rotate_logfile", "rotates the server log"),
    ("pg_promote", "promotes a standby server to primary"),
    ("set_config", "changes server settings, which can turn read-only mode off"),
    ("pg_file_", "writes, renames or deletes files on the database server"),
    ("query_to_xml", "runs SQL hidden in a text argument"),
    ("cursor_to_xml", "reads from a cursor whose SQL isn't shown"),
    ("pg_drop_replication_slot", "deletes a replication slot"),
)


def is_escape(name: str) -> bool:
    """Whether calling this function (lower-case name) is destructive."""
    return name in ESCAPE_FUNCTIONS or name.startswith(ESCAPE_PREFIXES)


def escape_effect(name: str) -> str:
    """Plain words for what an escape function does."""
    for prefix, text in _ESCAPE_EFFECTS:
        if name == prefix or name.startswith(prefix):
            return f"{name}() {text}"
    return f"{name}() reaches outside the database"
