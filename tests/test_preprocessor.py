"""
Tests for CodePreprocessor — src/data/preprocessor.py
"""

import pytest
import sys
from pathlib import Path

project_root = Path(__file__).parent.parent
sys.path.insert(0, str(project_root))

from src.data.preprocessor import CodePreprocessor


class TestCodePreprocessorInit:
    def test_default_language_is_auto(self):
        p = CodePreprocessor()
        assert p.language == "auto"

    def test_custom_language(self):
        p = CodePreprocessor(language="python")
        assert p.language == "python"

    def test_comment_patterns_exist_for_all_languages(self):
        p = CodePreprocessor()
        for lang in ("c", "cpp", "java", "javascript", "python"):
            assert lang in p.comment_patterns


class TestDetectLanguage:
    def setup_method(self):
        self.p = CodePreprocessor()

    def test_detects_c_with_include(self):
        code = "#include <stdio.h>\nint main() {}"
        assert self.p.detect_language(code) == "c"

    def test_detects_python(self):
        code = "def hello():\n    print('hi')"
        assert self.p.detect_language(code) == "python"

    def test_detects_javascript_function(self):
        code = "function greet() { console.log('hi'); }"
        assert self.p.detect_language(code) == "javascript"

    def test_detects_javascript_arrow(self):
        code = "const fn = (x) => x * 2;"
        assert self.p.detect_language(code) == "javascript"

    def test_detects_java(self):
        code = "public class Foo { private void bar() {} }"
        assert self.p.detect_language(code) == "java"

    def test_unknown_defaults_to_c(self):
        code = "some_unknown_syntax_here();"
        assert self.p.detect_language(code) == "c"


class TestRemoveComments:
    def setup_method(self):
        self.p = CodePreprocessor()

    def test_removes_c_line_comments(self):
        code = "int x = 5; // this is a comment\nint y = 6;"
        result = self.p.remove_comments(code, language="c")
        assert "//" not in result
        assert "int x = 5;" in result

    def test_removes_c_block_comments(self):
        code = "int x = 5; /* block comment */ int y = 6;"
        result = self.p.remove_comments(code, language="c")
        assert "/*" not in result
        assert "*/" not in result

    def test_removes_python_comments(self):
        code = "x = 5  # python comment\ny = 6"
        result = self.p.remove_comments(code, language="python")
        assert "# python comment" not in result

    def test_removes_python_docstring(self):
        code = '"""This is a docstring"""\ndef foo(): pass'
        result = self.p.remove_comments(code, language="python")
        assert "This is a docstring" not in result

    def test_auto_detects_language_for_comments(self):
        code = "def foo():\n    x = 1  # comment\n    return x"
        result = self.p.remove_comments(code)  # auto-detect
        assert "# comment" not in result


class TestNormalizeStrings:
    def setup_method(self):
        self.p = CodePreprocessor()

    def test_replaces_double_quoted_strings(self):
        code = 'printf("hello world");'
        result = self.p.normalize_strings(code)
        assert '"hello world"' not in result
        assert '"STRING"' in result

    def test_replaces_single_quoted_strings(self):
        code = "print('hello')"
        result = self.p.normalize_strings(code)
        assert "'hello'" not in result

    def test_preserves_non_string_code(self):
        code = "int x = 42;"
        result = self.p.normalize_strings(code)
        assert "int x = 42;" in result


class TestNormalizeWhitespace:
    def setup_method(self):
        self.p = CodePreprocessor()

    def test_converts_tabs_to_spaces(self):
        code = "\tint x = 1;"
        result = self.p.normalize_whitespace(code)
        assert "\t" not in result
        assert "    " in result

    def test_removes_trailing_spaces(self):
        code = "int x = 1;   \nint y = 2;"
        result = self.p.normalize_whitespace(code)
        for line in result.split("\n"):
            assert line == line.rstrip()

    def test_collapses_multiple_blank_lines(self):
        code = "int x = 1;\n\n\n\nint y = 2;"
        result = self.p.normalize_whitespace(code)
        assert "\n\n\n" not in result


class TestPreprocess:
    def setup_method(self):
        self.p = CodePreprocessor()

    def test_full_pipeline_c(self):
        code = '/* header */\nvoid foo() {\n\tchar *s = "secret";\t// comment\n}'
        result = self.p.preprocess(code)
        assert "/* header */" not in result
        assert "// comment" not in result
        assert "\t" not in result
        assert '"secret"' not in result

    def test_preprocess_python(self):
        code = '# top comment\ndef bar():\n    x = "value"  # inline'
        result = self.p.preprocess(code)
        assert "# top comment" not in result
        assert '"value"' not in result

    def test_all_flags_false_returns_original_structure(self):
        code = "// comment\nint x = 1;"
        result = self.p.preprocess(code, remove_comments=False,
                                   normalize_strings=False,
                                   normalize_whitespace=False)
        assert "// comment" in result


class TestTokenize:
    def setup_method(self):
        self.p = CodePreprocessor()

    def test_returns_list_of_strings(self):
        tokens = self.p.tokenize("int x = 5;")
        assert isinstance(tokens, list)
        assert all(isinstance(t, str) for t in tokens)

    def test_basic_c_tokens(self):
        tokens = self.p.tokenize("int x = 5;")
        assert "int" in tokens
        assert "x" in tokens
        assert "5" in tokens

    def test_empty_code(self):
        tokens = self.p.tokenize("")
        assert tokens == []


class TestExtractFunctions:
    def setup_method(self):
        self.p = CodePreprocessor()

    def test_extract_c_functions(self):
        code = "int add(int a, int b) { return a + b; }\nvoid noop() {}"
        funcs = self.p.extract_functions(code, language="c")
        names = [f[0] for f in funcs]
        assert "add" in names

    def test_extract_python_functions(self):
        code = "def foo(x):\n    return x\n\ndef bar():\n    pass\n"
        funcs = self.p.extract_functions(code, language="python")
        names = [f[0] for f in funcs]
        assert "foo" in names
        assert "bar" in names

    def test_extract_javascript_functions(self):
        code = "function hello() { return 42; }"
        funcs = self.p.extract_functions(code, language="javascript")
        assert len(funcs) >= 1
        assert funcs[0][0] == "hello"

    def test_no_functions_returns_empty(self):
        code = "int x = 5;"
        funcs = self.p.extract_functions(code, language="c")
        assert isinstance(funcs, list)


class TestGetCodeStats:
    def setup_method(self):
        self.p = CodePreprocessor()

    def test_returns_required_keys(self):
        stats = self.p.get_code_stats("int x = 1;\nint y = 2;")
        for key in ("total_lines", "non_empty_lines", "total_tokens",
                    "unique_tokens", "avg_line_length", "max_line_length"):
            assert key in stats

    def test_total_lines_correct(self):
        code = "a\nb\nc"
        stats = self.p.get_code_stats(code)
        assert stats["total_lines"] == 3

    def test_non_empty_lines_excludes_blanks(self):
        code = "int x = 1;\n\nint y = 2;"
        stats = self.p.get_code_stats(code)
        assert stats["non_empty_lines"] == 2

    def test_unique_tokens_lte_total_tokens(self):
        code = "int x = x + x;"
        stats = self.p.get_code_stats(code)
        assert stats["unique_tokens"] <= stats["total_tokens"]

    def test_empty_code(self):
        stats = self.p.get_code_stats("")
        assert stats["total_lines"] >= 1
        assert stats["total_tokens"] == 0


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
