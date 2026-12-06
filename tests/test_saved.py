"""Writing a result file without changing one that is already saved."""

import pytest

from advisor.saved import read_lines, write_result


def test_a_new_result_file_is_written(tmp_path):
    path = tmp_path / "result.json"

    write_result(path, "one\n")

    assert path.read_bytes() == b"one\n"


def test_a_saved_file_is_left_alone_when_the_text_is_the_same(tmp_path):
    path = tmp_path / "result.json"
    path.write_bytes(b"one\r\n")

    write_result(path, "one\n")  # the same text with the other line ending

    assert path.read_bytes() == b"one\r\n"


def test_a_saved_file_is_never_changed_and_the_refusal_names_it(tmp_path):
    path = tmp_path / "result.json"
    path.write_text("saved\n", encoding="utf-8")

    with pytest.raises(SystemExit) as stopped:
        write_result(path, "different\n")

    assert "result.json" in str(stopped.value) and "saved result" in str(stopped.value)
    assert path.read_text(encoding="utf-8") == "saved\n"


def test_a_results_file_is_read_as_one_json_object_a_line_and_blank_lines_are_skipped(tmp_path):
    path = tmp_path / "rows.jsonl"
    path.write_text('{"id": 1}\n\n{"id": 2}\n   \n', encoding="utf-8")

    assert read_lines(path) == [{"id": 1}, {"id": 2}]


def test_a_missing_results_file_is_an_error_not_an_empty_list(tmp_path):
    with pytest.raises(FileNotFoundError):
        read_lines(tmp_path / "missing.jsonl")


def test_a_write_that_fails_part_way_leaves_no_file_to_block_the_next_run(tmp_path, monkeypatch):
    path = tmp_path / "result.json"

    def broken(self, text, **kwargs):
        self.write_bytes(b"par")
        raise OSError("disk full")

    monkeypatch.setattr(type(path), "write_text", broken)

    with pytest.raises(OSError, match="disk full"):
        write_result(path, "whole result\n")

    assert not path.exists()
    assert list(tmp_path.iterdir()) == []  # the half-written .part file is not left behind
    monkeypatch.undo()
    write_result(path, "whole result\n")
    assert path.read_text(encoding="utf-8") == "whole result\n"
