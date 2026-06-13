"""
forms.py
========

Purpose
-------
This module analyzes HTML forms found on a page. It extracts *metadata only*
(no submission, no exploitation) about each `<form>` element, including its
action URL, HTTP method, and details about its input fields. This is useful
for a defensive security report because it helps the site owner understand:

- Which pages contain forms (potential attack surface, e.g., login forms,
  search forms, contact forms).
- Whether sensitive fields (like passwords) are present and whether the
  form is submitted over HTTPS.
- Whether forms include hidden fields (e.g., CSRF tokens) - their presence
  or absence is informative for security review.

Architecture
------------
The module exposes:

- `FormField`: a dataclass describing a single input/textarea/select element.
- `FormInfo`: a dataclass describing a single `<form>` element and its fields.
- `FormAnalyzer`: a class with a single primary method, `analyze(html, page_url)`,
  that parses a page's HTML and returns a list of `FormInfo` objects.

This module has no dependency on `crawler.py` - it operates purely on HTML
strings, making it easy to test independently. `app.py` calls
`FormAnalyzer.analyze()` for each crawled page.
"""

from dataclasses import dataclass, field
from urllib.parse import urljoin

from bs4 import BeautifulSoup

from scanner.utils import setup_logger

logger = setup_logger(__name__)


@dataclass
class FormField:
    """
    Represents a single input-like element within a form.

    Attributes
    ----------
    tag : str
        The HTML tag name: "input", "textarea", or "select".
    field_type : str
        The field's `type` attribute for `<input>` elements (e.g., "text",
        "password", "hidden", "email"). For `<textarea>` and `<select>`,
        this is set to the tag name itself ("textarea" / "select") since
        those elements don't have a `type` attribute.
    name : str
        The `name` attribute of the field, used as the key when the form
        is submitted. Empty string if not specified.
    is_password : bool
        True if this field is a password input (`type="password"`).
    is_hidden : bool
        True if this field is a hidden input (`type="hidden"`).
    """

    tag: str
    field_type: str
    name: str
    is_password: bool = False
    is_hidden: bool = False


@dataclass
class FormInfo:
    """
    Represents a single `<form>` element and its extracted metadata.

    Attributes
    ----------
    page_url : str
        The URL of the page on which this form was found.
    action : str
        The absolute URL the form submits to (resolved from the `action`
        attribute relative to `page_url`). If no `action` is specified,
        this defaults to `page_url` itself, matching browser behavior.
    method : str
        The HTTP method used to submit the form, uppercase (e.g., "GET",
        "POST"). Defaults to "GET" if not specified, matching HTML defaults.
    fields : list[FormField]
        All input/textarea/select fields found within the form.
    has_password_field : bool
        True if any field in the form is a password input. Useful for
        flagging login/registration forms for extra scrutiny (e.g.,
        ensuring the page is served over HTTPS).
    has_hidden_field : bool
        True if any field in the form is a hidden input. Hidden fields
        often carry CSRF tokens or other state.
    """

    page_url: str
    action: str
    method: str
    fields: list = field(default_factory=list)
    has_password_field: bool = False
    has_hidden_field: bool = False


class FormAnalyzer:
    """
    Extracts structural metadata about HTML forms for security review.

    This class performs purely passive, read-only analysis of HTML markup.
    It does NOT submit any forms, send any data, or interact with the
    target server beyond what has already been fetched by the crawler.
    """

    def analyze(self, html: str, page_url: str) -> list:
        """
        Parse a page's HTML and extract metadata for every `<form>` element.

        Parameters
        ----------
        html : str
            The raw HTML content of the page.
        page_url : str
            The absolute URL of the page, used to resolve relative form
            `action` attributes into absolute URLs.

        Returns
        -------
        list[FormInfo]
            A list of `FormInfo` objects, one per `<form>` element found.
            Returns an empty list if the page contains no forms or if the
            HTML is empty.
        """
        if not html:
            return []

        soup = BeautifulSoup(html, "html.parser")
        forms = soup.find_all("form")

        form_infos: list[FormInfo] = []

        for form_tag in forms:
            form_info = self._analyze_single_form(form_tag, page_url)
            form_infos.append(form_info)

        if form_infos:
            logger.debug("Found %d form(s) on %s", len(form_infos), page_url)

        return form_infos

    def _analyze_single_form(self, form_tag, page_url: str) -> FormInfo:
        """
        Extract metadata from a single `<form>` BeautifulSoup tag.

        Parameters
        ----------
        form_tag : bs4.Tag
            The `<form>` element to analyze.
        page_url : str
            The URL of the page containing the form, used to resolve the
            form's `action` attribute.

        Returns
        -------
        FormInfo
            Structured metadata describing the form and its fields.
        """
        # Resolve the form's action URL. If 'action' is missing or empty,
        # browsers submit the form back to the current page URL.
        raw_action = form_tag.get("action", "").strip()
        action_url = urljoin(page_url, raw_action) if raw_action else page_url

        # The HTTP method defaults to "GET" per the HTML specification.
        method = form_tag.get("method", "GET").strip().upper()
        if method not in ("GET", "POST"):
            # Some forms specify invalid methods; normalize to GET as the
            # browser would.
            method = "GET"

        fields: list[FormField] = []

        # --- <input> elements ---
        for input_tag in form_tag.find_all("input"):
            input_type = input_tag.get("type", "text").strip().lower()
            if input_type == "":
                input_type = "text"  # The HTML default type for <input>.

            name = input_tag.get("name", "").strip()

            fields.append(
                FormField(
                    tag="input",
                    field_type=input_type,
                    name=name,
                    is_password=(input_type == "password"),
                    is_hidden=(input_type == "hidden"),
                )
            )

        # --- <textarea> elements ---
        for textarea_tag in form_tag.find_all("textarea"):
            name = textarea_tag.get("name", "").strip()
            fields.append(
                FormField(
                    tag="textarea",
                    field_type="textarea",
                    name=name,
                )
            )

        # --- <select> elements ---
        for select_tag in form_tag.find_all("select"):
            name = select_tag.get("name", "").strip()
            fields.append(
                FormField(
                    tag="select",
                    field_type="select",
                    name=name,
                )
            )

        # Determine summary flags by checking if any field matches.
        has_password = any(f.is_password for f in fields)
        has_hidden = any(f.is_hidden for f in fields)

        return FormInfo(
            page_url=page_url,
            action=action_url,
            method=method,
            fields=fields,
            has_password_field=has_password,
            has_hidden_field=has_hidden,
        )