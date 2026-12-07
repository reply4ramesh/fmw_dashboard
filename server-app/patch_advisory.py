import re


ACTION_STATUS = "updates_recommended"
CURRENT_STATUS = "latest"


def _bundle_label(opatch):
    patches = list((opatch or {}).get("patches") or [])
    patterns = (
        re.compile(r"stack patch bundle", re.I),
        re.compile(r"(?:^|\s)(?:bundle patch|bp)(?:\s|$)", re.I),
    )
    for pattern in patterns:
        for patch in patches:
            description = str(patch.get("description") or "").strip()
            if pattern.search(description):
                patch_id = str(patch.get("patchId") or "").strip()
                return "{0}{1}".format("{0} - ".format(patch_id) if patch_id else "", description)
    return "Base level or no recognized bundle patch"


def _opatch_records(product_metrics):
    records = []
    for product, metrics in (product_metrics or {}).items():
        if not isinstance(metrics, dict):
            continue
        opatch = metrics.get("opatch") or {}
        if isinstance(opatch, dict) and opatch.get("recommendation"):
            records.append((str(product).lower(), opatch))
        for node in metrics.get("oracleHomeNodes") or []:
            node_opatch = (node or {}).get("opatch") or {}
            if isinstance(node_opatch, dict) and node_opatch.get("recommendation"):
                records.append((str(product).lower(), node_opatch))
    return records


def _recommendation_key(recommendation):
    return (
        str(recommendation.get("latestPatchId") or ""),
        str(recommendation.get("latestRelease") or ""),
        str(recommendation.get("recommendationScope") or ""),
    )


def _verification_state(environment, dashboard, recommendations):
    server = dashboard.get("server") or {}
    status = str(dashboard.get("status") or server.get("status") or "").lower()
    if server.get("reachable") is False or status in ("down", "offline", "unreachable"):
        return "down", "Environment is down or unreachable; its patch level could not be verified."
    if (environment.get("collection") or {}).get("enabled") is False:
        return "collection_disabled", "Scheduled collection is disabled; its patch level has not been verified."
    if dashboard.get("collectorError") or server.get("error"):
        return "collection_failed", "The latest collection failed before patch inventory could be verified."
    if not dashboard or not dashboard.get("generatedAt"):
        return "not_collected", "No completed collection snapshot is available yet."
    if recommendations:
        return "opatch_incomplete", "OPatch data was collected, but PatchPilot could not determine the patch posture."
    return "opatch_missing", "The latest snapshot does not contain usable OPatch recommendation data."


def build_patch_advisory(environments, snapshots):
    snapshots = snapshots or {}
    rows = []
    latest_levels = {}
    for environment in environments or []:
        environment_id = str(environment.get("id") or "")
        environment_name = environment.get("name") or environment_id or "Environment"
        dashboard = snapshots.get(environment_id) or {}
        recommendations = []
        seen = set()
        for product, opatch in _opatch_records(dashboard.get("productMetrics") or {}):
            recommendation = opatch.get("recommendation") or {}
            key = _recommendation_key(recommendation)
            if not key[0] or key in seen:
                continue
            seen.add(key)
            status = str(recommendation.get("status") or "unknown").lower()
            scope = str(recommendation.get("recommendationScope") or "component").lower()
            patch_kind = "Bundle Patch" if scope == "product_bundle" else "Stack Patch Bundle"
            recommended_level = "{0} - {1}".format(
                recommendation.get("latestPatchId") or "-",
                recommendation.get("latestRelease") or patch_kind,
            )
            item = {
                "product": product,
                "status": status,
                "patchKind": patch_kind,
                "currentLevel": _bundle_label(opatch),
                "recommendedLevel": recommended_level,
                "latestPatchId": recommendation.get("latestPatchId") or "",
                "latestRelease": recommendation.get("latestRelease") or "",
                "components": recommendation.get("components") or [],
            }
            recommendations.append(item)
            latest_levels[key] = {
                "patchKind": patch_kind,
                "patchId": item["latestPatchId"],
                "release": item["latestRelease"],
            }

        behind = [item for item in recommendations if item["status"] == ACTION_STATUS]
        current = [item for item in recommendations if item["status"] == CURRENT_STATUS]
        if behind:
            status = "behind"
            primary = behind[0]
        elif current and len(current) == len(recommendations):
            status = "current"
            primary = current[0]
        else:
            status = "unknown"
            primary = recommendations[0] if recommendations else {}
        verification_code, verification_message = _verification_state(environment, dashboard, recommendations)
        rows.append({
            "environmentId": environment_id,
            "environmentName": environment_name,
            "status": status,
            "product": primary.get("product") or "",
            "currentLevel": primary.get("currentLevel") or "Not collected",
            "recommendedLevel": primary.get("recommendedLevel") or "Not determined",
            "patchKind": primary.get("patchKind") or "SPB/BP",
            "recommendations": recommendations,
            "generatedAt": dashboard.get("generatedAt") or "",
            "verificationCode": "verified" if status != "unknown" else verification_code,
            "verificationMessage": "Patch posture verified." if status != "unknown" else verification_message,
        })

    behind_rows = [row for row in rows if row["status"] == "behind"]
    current_rows = [row for row in rows if row["status"] == "current"]
    unknown_rows = [row for row in rows if row["status"] == "unknown"]
    return {
        "status": "warning" if behind_rows else ("current" if current_rows else "unknown"),
        "behindCount": len(behind_rows),
        "currentCount": len(current_rows),
        "unknownCount": len(unknown_rows),
        "environments": rows,
        "behindEnvironments": behind_rows,
        "unknownEnvironments": unknown_rows,
        "latestLevels": list(latest_levels.values()),
    }
