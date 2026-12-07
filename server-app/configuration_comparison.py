import json
import re


SECRET_PATTERN = re.compile(r"password|passphrase|credential|secret|privatekey|token", re.I)
VOLATILE_PATTERN = re.compile(r"generated|duration|elapsed|timestamp|lastRun|latestActivity|output|error|message", re.I)
PRODUCT_ORDER = ("oam", "oig", "oid", "oud", "oaa", "soa", "ohs", "weblogic")
PRODUCT_LABELS = {
    "oam": "OAM",
    "oig": "OIG / OIM",
    "oid": "OID",
    "oud": "OUD",
    "oaa": "OAA",
    "soa": "SOA",
    "ohs": "OHS",
    "weblogic": "WebLogic",
}
WEBLOGIC_PRODUCTS = {"oam", "oig", "soa", "weblogic"}


def _display(value):
    if value is None or value == "":
        return "Not reported"
    if isinstance(value, bool):
        return "Enabled" if value else "Disabled"
    if isinstance(value, (dict, list)):
        return json.dumps(value, sort_keys=True, separators=(",", ":"))
    return str(value)


def _flatten(value, prefix="", result=None, limit=700):
    result = result if result is not None else {}
    if len(result) >= limit:
        return result
    if isinstance(value, dict):
        for key in sorted(value):
            path = "%s.%s" % (prefix, key) if prefix else str(key)
            if SECRET_PATTERN.search(path) or VOLATILE_PATTERN.search(path):
                continue
            _flatten(value[key], path, result, limit)
    elif isinstance(value, list):
        if all(not isinstance(item, (dict, list)) for item in value):
            result[prefix] = _display(sorted(str(item) for item in value))
        else:
            for index, item in enumerate(value[:100]):
                name = ""
                if isinstance(item, dict):
                    name = str(item.get("name") or item.get("server") or item.get("id") or item.get("mount") or "")
                suffix = re.sub(r"[^A-Za-z0-9_.-]+", "_", name).strip("_") or str(index + 1)
                _flatten(item, "%s[%s]" % (prefix, suffix), result, limit)
    elif prefix:
        result[prefix] = _display(value)
    return result


def _environment_products(environment):
    configured = environment.get("products") or {}
    selected = [key for key in PRODUCT_ORDER if bool(configured.get(key))]
    environment_type = str(environment.get("environmentType") or "").strip().lower()
    if environment_type == "oim":
        environment_type = "oig"
    if not selected and environment_type in PRODUCT_LABELS:
        selected.append(environment_type)
    return selected


def comparison_targets(environments, snapshots):
    targets = []
    for environment in environments:
        environment_id = str(environment.get("id") or "").strip()
        if not environment_id:
            continue
        snapshot = snapshots.get(environment_id) or {}
        name = environment.get("name") or environment_id
        host = ((environment.get("server") or {}).get("host") or "")
        products = _environment_products(environment)
        targets.append({
            "id": "env:%s" % environment_id,
            "environmentId": environment_id,
            "name": name,
            "host": host,
            "kind": "profile",
            "label": name,
            "products": products,
        })
        if "weblogic" not in products:
            continue
        for index, node in enumerate((snapshot.get("server") or {}).get("clusterNodes") or []):
            node_host = node.get("host") or node.get("actualHostname") or node.get("configuredHost") or ""
            node_name = node.get("name") or node.get("nodeName") or node_host or "Node %s" % (index + 1)
            targets.append({
                "id": "node:%s:%s" % (environment_id, index),
                "environmentId": environment_id,
                "name": "%s / %s" % (name, node_name),
                "host": node_host,
                "kind": "clusterNode",
                "label": node_name,
                "products": ["weblogic"],
            })
    return targets


def comparison_products(targets):
    products = []
    for product_id in PRODUCT_ORDER:
        profile_count = len([item for item in targets if item.get("kind") == "profile" and product_id in (item.get("products") or [])])
        target_count = len([item for item in targets if product_id in (item.get("products") or [])])
        if target_count:
            products.append({
                "id": product_id,
                "label": PRODUCT_LABELS[product_id],
                "profileCount": profile_count,
                "targetCount": target_count,
                "comparable": target_count >= 2,
            })
    return products


def _product_profile(environment, product_id):
    profile = {
        "identity": {
            "environmentType": environment.get("environmentType"),
            "selectedProduct": product_id,
        },
        product_id: environment.get(product_id) or {},
    }
    if product_id in WEBLOGIC_PRODUCTS:
        profile["weblogic"] = environment.get("weblogic") or {}
    return profile


def _target_values(target, environments_by_id, snapshots, product_id):
    environment_id = target["environmentId"]
    environment = environments_by_id[environment_id]
    snapshot = snapshots.get(environment_id) or {}
    server_snapshot = snapshot.get("server") or {}
    product_metrics = snapshot.get("productMetrics") or {}
    profile = _product_profile(environment, product_id)
    collected = product_metrics.get(product_id) or {}
    if target["kind"] == "clusterNode":
        index = int(target["id"].rsplit(":", 1)[1])
        nodes = server_snapshot.get("clusterNodes") or []
        node = nodes[index] if index < len(nodes) else {}
        infrastructure = {"profile": environment.get("server") or {}, "collected": node}
        node_host = str(node.get("host") or node.get("actualHostname") or node.get("configuredHost") or "").lower()
        oracle_nodes = [
            item for item in collected.get("oracleHomeNodes") or []
            if node_host and node_host in str(item.get("host") or "").lower()
        ]
        product = {"profile": profile, "collected": {"oracleHomeNodes": oracle_nodes}}
    else:
        infrastructure = {
            "profile": {
                "server": environment.get("server") or {},
                "serverMetrics": environment.get("serverMetrics") or {},
            },
            "collected": server_snapshot,
        }
        product = {"profile": profile, "collected": collected}
    return {"infrastructure": _flatten(infrastructure), "product": _flatten(product)}


def build_comparison(environments, snapshots, baseline_id, target_ids, product_id=""):
    product_id = str(product_id or "").strip().lower()
    if product_id not in PRODUCT_LABELS:
        raise ValueError("Select one product to compare.")
    targets = comparison_targets(environments, snapshots)
    eligible = [item for item in targets if product_id in (item.get("products") or [])]
    targets_by_id = {item["id"]: item for item in eligible}
    if baseline_id not in targets_by_id:
        raise ValueError("Select a baseline that contains %s." % PRODUCT_LABELS[product_id])
    requested_ids = [str(item) for item in target_ids or []]
    invalid_ids = [item for item in requested_ids if item != baseline_id and item not in targets_by_id]
    if invalid_ids:
        raise ValueError("Every comparison target must contain %s and still be an active profile." % PRODUCT_LABELS[product_id])
    selected = [targets_by_id[item] for item in requested_ids if item in targets_by_id and item != baseline_id]
    if not selected:
        raise ValueError("Select at least one other target containing %s." % PRODUCT_LABELS[product_id])
    environments_by_id = {str(item.get("id") or ""): item for item in environments}
    baseline = targets_by_id[baseline_id]
    members = [baseline] + selected
    values = {item["id"]: _target_values(item, environments_by_id, snapshots, product_id) for item in members}
    sections = {}
    for category in ("product", "infrastructure"):
        all_paths = sorted(set().union(*(set(values[item["id"]][category]) for item in members)))
        rows = []
        for path in all_paths:
            baseline_value = values[baseline_id][category].get(path, "Not reported")
            compared = []
            different = False
            for item in selected:
                value = values[item["id"]][category].get(path, "Not reported")
                match = value == baseline_value
                different = different or not match
                compared.append({"targetId": item["id"], "value": value, "match": match})
            rows.append({"path": path, "label": path.split(".")[-1], "baseline": baseline_value, "targets": compared, "status": "different" if different else "match"})
        sections[category] = {
            "rows": rows,
            "differences": len([row for row in rows if row["status"] == "different"]),
            "matches": len([row for row in rows if row["status"] == "match"]),
        }
    return {
        "baseline": baseline,
        "targets": selected,
        "sections": sections,
        "targetCount": len(selected),
        "product": {"id": product_id, "label": PRODUCT_LABELS[product_id]},
        "source": "latest collector snapshots",
    }
