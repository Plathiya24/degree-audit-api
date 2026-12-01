"""Phase 4: graduation pathway via Kahn's topological sort over the prereq DAG.

* nodes = catalog courses the student has not completed (status "Completed")
* edge A -> B when A is a prerequisite of B and A is also still to be taken
* courses cross-listed with a completed course are skipped as well
* prerequisites that are already completed, or not in the catalog, are satisfied
* each term takes up to MAX_PER_TERM courses whose in-degree is 0, so every
  prerequisite lands in a strictly earlier term than the course that needs it
* courses caught in a prerequisite cycle cannot be ordered and are left out
"""

from audit import cross_partners, is_completed, normalize_code, normalize_term, term_key

MAX_PER_TERM = 5
DEFAULT_START = "26F"


def next_term(term):
    """'26F' -> '27W', '27W' -> '27F'. Spring/Summer roll into the Fall."""
    norm = normalize_term(term)
    year, season = int(norm[:2]), norm[2:]
    if season == "F":
        return f"{(year + 1) % 100:02d}W"
    return f"{year:02d}F"


def start_term(history, plan):
    terms = [normalize_term(r.get("term")) for r in list(history) + list(plan)]
    terms = [t for t in terms if term_key(t)[0] != 9999]
    if not terms:
        return DEFAULT_START
    return next_term(max(terms, key=term_key))


def build_pathway(student_id, history, plan, catalog, max_per_term=MAX_PER_TERM):
    completed = {normalize_code(r.get("course_code")) for r in history if is_completed(r)}
    # a course cross-listed with a completed one earns no new credit, so skip it too
    done = set(completed)
    for code in completed:
        done |= cross_partners(code, catalog)
    remaining = {key: course for key, course in catalog.items() if key not in done}

    prereqs = {}
    dependents = {key: [] for key in remaining}
    for key, course in remaining.items():
        needed = {normalize_code(p) for p in course.get("prerequisites") or []}
        needed = {p for p in needed if p in remaining and p != key}
        prereqs[key] = needed
        for p in needed:
            dependents[p].append(key)

    in_degree = {key: len(needed) for key, needed in prereqs.items()}
    ready = sorted(key for key, degree in in_degree.items() if degree == 0)

    pathway = []
    term = start_term(history, plan)
    while ready:
        this_term, ready = ready[:max_per_term], ready[max_per_term:]
        pathway.append(
            {"term": term, "courses": [remaining[k].get("course_code") or k for k in this_term]}
        )
        unlocked = []
        for key in this_term:
            for child in dependents[key]:
                in_degree[child] -= 1
                if in_degree[child] == 0:
                    unlocked.append(child)
        # newly unlocked courses wait for the next term (prereq must be earlier)
        ready = sorted(set(ready) | set(unlocked))
        term = next_term(term)

    return {"student_id": str(student_id), "recommended_pathway": pathway}
