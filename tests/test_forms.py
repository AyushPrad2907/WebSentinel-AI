"""
Tests for scanner.forms module.

Covers FormAnalyzer.analyze() behavior including form extraction,
field detection, URL resolution, method normalization, and edge cases.
"""

import pytest

from scanner.forms import FormAnalyzer, FormField, FormInfo


@pytest.fixture
def analyzer():
    """Provide a fresh FormAnalyzer instance for each test."""
    return FormAnalyzer()


PAGE_URL = "https://example.com/page"


# ── Empty / no-form HTML ────────────────────────────────────────────

class TestEmptyHTML:
    def test_empty_string_returns_empty_list(self, analyzer):
        assert analyzer.analyze("", PAGE_URL) == []

    def test_html_without_forms_returns_empty_list(self, analyzer):
        html = "<html><body><p>No forms here</p></body></html>"
        assert analyzer.analyze(html, PAGE_URL) == []


# ── Action attribute ────────────────────────────────────────────────

class TestFormAction:
    def test_single_form_with_action_and_post(self, analyzer):
        html = '<form action="/submit" method="POST"><input name="q"></form>'
        results = analyzer.analyze(html, PAGE_URL)

        assert len(results) == 1
        form = results[0]
        assert form.action == "https://example.com/submit"
        assert form.method == "POST"

    def test_form_without_action_defaults_to_page_url(self, analyzer):
        html = '<form><input name="q"></form>'
        results = analyzer.analyze(html, PAGE_URL)

        assert len(results) == 1
        assert results[0].action == PAGE_URL

    def test_relative_action_resolved_against_page_url(self, analyzer):
        html = '<form action="search"><input name="q"></form>'
        results = analyzer.analyze(html, PAGE_URL)

        assert results[0].action == "https://example.com/search"

    def test_absolute_action_url_preserved(self, analyzer):
        html = '<form action="https://other.com/endpoint"><input name="q"></form>'
        results = analyzer.analyze(html, PAGE_URL)

        assert results[0].action == "https://other.com/endpoint"


# ── Method attribute ────────────────────────────────────────────────

class TestFormMethod:
    def test_form_without_method_defaults_to_get(self, analyzer):
        html = '<form action="/search"><input name="q"></form>'
        results = analyzer.analyze(html, PAGE_URL)

        assert results[0].method == "GET"

    def test_method_post_is_uppercase(self, analyzer):
        html = '<form method="post"><input name="q"></form>'
        results = analyzer.analyze(html, PAGE_URL)

        assert results[0].method == "POST"

    def test_invalid_method_normalized_to_get(self, analyzer):
        html = '<form method="DELETE"><input name="q"></form>'
        results = analyzer.analyze(html, PAGE_URL)

        assert results[0].method == "GET"

    def test_method_put_normalized_to_get(self, analyzer):
        html = '<form method="PUT"><input name="q"></form>'
        results = analyzer.analyze(html, PAGE_URL)

        assert results[0].method == "GET"


# ── Password field detection ────────────────────────────────────────

class TestPasswordField:
    def test_password_field_sets_has_password_field(self, analyzer):
        html = """
        <form action="/login" method="POST">
            <input type="text" name="username">
            <input type="password" name="pass">
        </form>
        """
        results = analyzer.analyze(html, PAGE_URL)
        form = results[0]

        assert form.has_password_field is True

        password_fields = [f for f in form.fields if f.is_password]
        assert len(password_fields) == 1
        assert password_fields[0].name == "pass"
        assert password_fields[0].field_type == "password"

    def test_no_password_field_has_password_field_false(self, analyzer):
        html = '<form><input type="text" name="q"></form>'
        results = analyzer.analyze(html, PAGE_URL)

        assert results[0].has_password_field is False


# ── Hidden field detection ──────────────────────────────────────────

class TestHiddenField:
    def test_hidden_field_sets_has_hidden_field(self, analyzer):
        html = """
        <form action="/submit" method="POST">
            <input type="hidden" name="csrf" value="tok123">
            <input type="text" name="data">
        </form>
        """
        results = analyzer.analyze(html, PAGE_URL)
        form = results[0]

        assert form.has_hidden_field is True

        hidden_fields = [f for f in form.fields if f.is_hidden]
        assert len(hidden_fields) == 1
        assert hidden_fields[0].name == "csrf"
        assert hidden_fields[0].field_type == "hidden"

    def test_no_hidden_field_has_hidden_field_false(self, analyzer):
        html = '<form><input type="text" name="q"></form>'
        results = analyzer.analyze(html, PAGE_URL)

        assert results[0].has_hidden_field is False


# ── Textarea and select extraction ──────────────────────────────────

class TestTextareaAndSelect:
    def test_textarea_extracted_with_correct_tag_and_type(self, analyzer):
        html = '<form><textarea name="bio"></textarea></form>'
        results = analyzer.analyze(html, PAGE_URL)
        form = results[0]

        textarea_fields = [f for f in form.fields if f.tag == "textarea"]
        assert len(textarea_fields) == 1
        assert textarea_fields[0].field_type == "textarea"
        assert textarea_fields[0].name == "bio"
        assert textarea_fields[0].is_password is False
        assert textarea_fields[0].is_hidden is False

    def test_select_extracted_with_correct_tag_and_type(self, analyzer):
        html = """
        <form>
            <select name="country">
                <option value="us">US</option>
                <option value="uk">UK</option>
            </select>
        </form>
        """
        results = analyzer.analyze(html, PAGE_URL)
        form = results[0]

        select_fields = [f for f in form.fields if f.tag == "select"]
        assert len(select_fields) == 1
        assert select_fields[0].field_type == "select"
        assert select_fields[0].name == "country"


# ── Multiple forms ──────────────────────────────────────────────────

class TestMultipleForms:
    def test_multiple_forms_returns_multiple_form_infos(self, analyzer):
        html = """
        <form action="/login" method="POST">
            <input type="text" name="user">
            <input type="password" name="pass">
        </form>
        <form action="/search" method="GET">
            <input type="text" name="q">
        </form>
        """
        results = analyzer.analyze(html, PAGE_URL)

        assert len(results) == 2

        login_form = results[0]
        assert login_form.action == "https://example.com/login"
        assert login_form.method == "POST"
        assert login_form.has_password_field is True

        search_form = results[1]
        assert search_form.action == "https://example.com/search"
        assert search_form.method == "GET"
        assert search_form.has_password_field is False


# ── Input type edge cases ──────────────────────────────────────────

class TestInputTypeEdgeCases:
    def test_input_with_empty_type_defaults_to_text(self, analyzer):
        html = '<form><input type="" name="field1"></form>'
        results = analyzer.analyze(html, PAGE_URL)
        form = results[0]

        assert len(form.fields) == 1
        assert form.fields[0].field_type == "text"

    def test_input_without_type_defaults_to_text(self, analyzer):
        html = '<form><input name="field1"></form>'
        results = analyzer.analyze(html, PAGE_URL)

        assert form.fields[0].field_type == "text" if (form := results[0]) else False

    def test_all_fields_have_page_url_set(self, analyzer):
        html = '<form action="/go"><input name="x"></form>'
        results = analyzer.analyze(html, PAGE_URL)

        assert results[0].page_url == PAGE_URL


# ── FormField and FormInfo are proper dataclasses ───────────────────

class TestDataclasses:
    def test_form_field_attributes(self):
        field = FormField(
            tag="input",
            field_type="email",
            name="email",
            is_password=False,
            is_hidden=False,
        )
        assert field.tag == "input"
        assert field.field_type == "email"
        assert field.name == "email"

    def test_form_info_defaults(self):
        info = FormInfo(page_url="https://x.com", action="https://x.com", method="GET")
        assert info.fields == []
        assert info.has_password_field is False
        assert info.has_hidden_field is False
