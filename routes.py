"""Check Drupal *.routing.yml files for the access and CSRF shapes that advisories keep fixing.

Runs inside the Semgrep image (it ships ruamel.yaml): python3 routes.py <dir>
Prints one JSON object per finding: {"check_id", "path", "route", "line", "message", "class"}.
"""
import json
import os
import re
import sys

from ruamel.yaml import YAML

ACCESS_KEYS = {
    "_permission", "_access", "_custom_access", "_entity_access", "_entity_create_access",
    "_entity_create_any_access", "_role", "_user_is_logged_in", "_access_admin_theme",
    "_access_user_register", "_access_theme", "_field_ui_view_mode_access",
    "_field_ui_form_mode_access", "_field_ui_field_delete_access", "_entity_bundles",
    "_access_rest_csrf", "_csrf_token", "_access_content_translation_overview",
}
FORM_KEYS = {"_form", "_entity_form", "_entity_list", "_entity_view", "_wizard"}
STATE_VERB = re.compile(
    r"(delete|remove|toggle|approve|reject|cancel|enable|disable|clear|reset|run|sync|"
    r"import|export|publish|unpublish|install|uninstall|revert|flush|purge|rebuild|"
    r"send|block|unblock|ban|grant|revoke|vote|flag|unflag|subscribe|unsubscribe|"
    r"activate|deactivate|regenerate|execute|trigger|retry|ajax|callback|save|update)",
    re.I,
)
CSRF_REQ = {"_csrf_token", "_csrf_request_header_token", "_access_rest_csrf"}


def emit(check, path, route, line, message, cls):
    print(json.dumps({"check_id": check, "path": path, "route": route, "line": line,
                      "message": message, "class": cls}))


def check_file(path, rel):
    yaml = YAML(typ="rt")
    try:
        data = yaml.load(open(path, encoding="utf-8"))
    except Exception as e:  # noqa: BLE001 - report and go on
        emit("routing-parse-error", rel, "", 0, str(e)[:200], "error")
        return
    if not isinstance(data, dict):
        return
    for name, route in data.items():
        if not isinstance(route, dict) or name == "route_callbacks":
            continue
        line = (route.lc.line + 1) if hasattr(route, "lc") else 0
        defaults = route.get("defaults") or {}
        req = route.get("requirements") or {}
        opts = route.get("options") or {}
        path_ = str(route.get("path", ""))
        methods = [m.upper() for m in (route.get("methods") or [])]
        is_controller = "_controller" in defaults and not FORM_KEYS & set(defaults)
        if not ACCESS_KEYS & set(req):
            emit("route-no-access-requirement", rel, name, line,
                 f"Route {name} ({path_}) has no access requirement: anyone can reach it.", "access")
        if str(req.get("_access", "")).upper() == "TRUE":
            emit("route-public", rel, name, line,
                 f"Route {name} ({path_}) is open to everyone (_access: 'TRUE'); check that is intended.",
                 "access")
        if is_controller and not CSRF_REQ & set(req) and not opts.get("_csrf_request_header_mode"):
            auth = opts.get("_auth")
            cookie = auth is None or "cookie" in [str(a) for a in auth]
            if (not methods or "GET" in methods) and STATE_VERB.search(name + " " + path_):
                emit("route-get-state-change-no-csrf", rel, name, line,
                     f"Route {name} ({path_}) looks like it changes state on GET with no _csrf_token. "
                     "A link on another site can trigger it for a logged-in user.", "csrf")
            elif methods and set(methods) & {"POST", "PUT", "PATCH", "DELETE"} and cookie:
                emit("route-post-no-csrf-header", rel, name, line,
                     f"Route {name} ({path_}) accepts {','.join(methods)} with cookie auth and no "
                     "_csrf_request_header_token. A form on another site can post to it.", "csrf")


def main(root, skip=()):
    skipped = {"vendor", "node_modules", "core", "contrib", ".git", "tests", *skip}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in skipped]
        for f in filenames:
            if f.endswith(".routing.yml"):
                p = os.path.join(dirpath, f)
                check_file(p, os.path.relpath(p, root))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2:])
