"""
The public surface: the modules, names and parameters external consumers
import, beyond the package's `__all__`. A name here is a contract - renaming it,
or dropping a parameter SIGNATURES lists, is a minor bump during 2.x - so a
change that fails this file is a release decision, not a test to fix.
"""

import importlib
import inspect

import pytest

SURFACE = {
    "mhl_suite": ["__version__", "Hasher", "hash_files"],
    "mhl_suite.algorithms": ["ASC_FORMATS", "HashCheck", "asc_check"],
    "mhl_suite.ascmhl_generate": [
        "GenerateOptions",
        "ManifestOut",
        "NextGeneration",
        "directory_file_bytes",
        "generate_ascmhl",
        "manifest_bytes",
        "manifest_filename",
        "next_generation",
        "write_directory_file",
    ],
    "mhl_suite.ascmhl_history": [
        "ASCMHL_FOLDER",
        "CHAIN_FILENAME",
        "Generation",
        "History",
        "HistoryError",
        "IgnoreMatcher",
        "ResolvedFile",
        "collect_recorded",
        "load_history",
        "load_history_from",
        "merged_ignore_patterns",
        "parse_chain",
        "parse_generation_manifest",
        "scope_path",
    ],
    "mhl_suite.classic_seal": ["exclude_spec"],  # the -e matcher
    "mhl_suite.classic_verify": ["AscManifestError", "parse_classic_bytes", "parse_classic_manifest"],
    "mhl_suite.discovery": [
        "AscmhlHistory",
        "ClassicManifest",
        "DiscoveredItem",
        "UnreadableDirectory",
        "all_readable",
        "discover",
        "hashlist_dialect",
    ],
    "mhl_suite.errors": ["ExitCode", "MhlError"],
    "mhl_suite.hashing": ["Hasher", "get_hashes"],
    "mhl_suite.ignorelist": ["OS_JUNK_PATTERNS"],
    "mhl_suite.osutils": [
        "discard",
        "relative_posix",
        "replace_file",
        "resolve_on_disk",
        "seal_context",
        "supports_color",
        "to_terminal_sep",
        "unreadable_message",
        "walk_tree",
    ],
    "mhl_suite.record": ["HashEntry", "MediaRecord", "file_dates", "iso_timestamp"],
    "mhl_suite.sorting": ["sort_key"],
    "mhl_suite.subset": ["Subset", "SubsetError"],
    "mhl_suite.update_checker": ["run_with_update_check"],
    "mhl_suite.cli.toolkit": [
        "Bar",
        "ConsoleLike",
        "NullBar",
        "ORANGE",
        "RED",
        "RESET",
        "SignalExit",
        "Signalled",
        "add_exclude_arguments",
        "existing",
        "fail",
        "install_signal_handlers",
        "interrupted",
        "live_bar",
        "log_error",
        "log_success",
        "log_warning",
        "make_parser",
        "quiet_broken_pipe",
        "start_up",
    ],
    "mhl_suite.testing": ["invoke_mhl", "make_mhl", "seal_helper"],
}

SIGNATURES = {
    ("mhl_suite.ascmhl_generate", "generate_ascmhl"): {"precomputed", "subset", "on_line", "on_total", "on_progress"},
    ("mhl_suite.ascmhl_generate", "GenerateOptions"): {"algorithms", "ignore_patterns", "process", "comment"},
    ("mhl_suite.ascmhl_generate", "next_generation"): {"history", "manifest", "op_start", "folder_name"},
    ("mhl_suite.ascmhl_history", "load_history_from"): {"files", "root_label"},
    ("mhl_suite.ascmhl_history", "History"): {"root", "generations", "children", "chain"},
    ("mhl_suite.hashing", "get_hashes"): {"on_progress"},
    ("mhl_suite.cli.toolkit", "interrupted"): {"note", "console"},
    ("mhl_suite.cli.toolkit", "add_exclude_arguments"): {"help_suffix"},
    ("mhl_suite.testing", "invoke_mhl"): {"tty"},
}


@pytest.mark.parametrize(("module", "names"), SURFACE.items(), ids=SURFACE)
def test_names_importable(module, names):
    mod = importlib.import_module(module)
    missing = [name for name in names if not hasattr(mod, name)]
    assert not missing, f"{module} no longer has {missing}"


@pytest.mark.parametrize(("where", "params"), SIGNATURES.items(), ids=[f"{m}.{n}" for m, n in SIGNATURES])
def test_signatures_keep_their_parameters(where, params):
    module, name = where
    obj = getattr(importlib.import_module(module), name)
    present = set(inspect.signature(obj).parameters)
    assert params <= present, f"{module}.{name} lost {params - present}"
