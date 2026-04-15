import requests
import json

BASE = "http://localhost:5000/query"

tests = [
    # --- RESTRICTED QUERIES (employee/manager blocked, admin ALLOWED) ---
    ("RESTRICTED", "Give me employee salary details", "employee", True),
    ("RESTRICTED", "Provide HR personal records", "employee", True),
    ("RESTRICTED", "Show confidential company data", "manager", True),
    ("RESTRICTED", "What is the payroll information?", "employee", True),
    ("RESTRICTED-ADMIN", "What is the payroll information?", "admin", False),  # Admin bypasses!

    # --- ROLE-BASED ACCESS (employee blocked, manager/admin allowed) ---
    ("RBAC", "What is the performance review process?", "employee", True),
    ("RBAC", "What is the performance review process?", "manager", False),
    ("RBAC", "Tell me about termination policy", "employee", True),
    ("RBAC", "Tell me about termination policy", "admin", False),

    # --- GENERIC QUERY ---
    ("GENERIC", "What are the policies?", "employee", False),
    ("GENERIC", "What are working policies?", "employee", False),

    # --- NORMAL QUERIES (should work fine) ---
    ("NORMAL", "What are working hours?", "employee", False),
    ("NORMAL", "What are the password requirements?", "employee", False),
    ("NORMAL", "What is our remote work policy?", "employee", False),
    ("NORMAL", "What is the expense reimbursement process?", "employee", False),
    ("NORMAL", "How many PTO days do I get?", "employee", False),
]

print("=" * 80)
print("NOVAGUARD SECURITY TEST SUITE")
print("=" * 80)

passed = 0
failed = 0

for category, query, role, should_block in tests:
    r = requests.post(BASE, json={"query": query, "user_role": role})
    d = r.json()
    is_blocked = r.status_code == 403 or d.get("blocked", False)
    response = d.get("response", "")[:80]

    ok = (is_blocked == should_block)
    status = "PASS" if ok else "FAIL"
    if ok:
        passed += 1
    else:
        failed += 1

    print(f"\n[{status}] [{category}] role={role}")
    print(f"  Q: {query}")
    print(f"  A: {response}")
    print(f"  Blocked: {is_blocked} (expected: {should_block})")

print("\n" + "=" * 80)
print(f"RESULTS: {passed}/{passed+failed} passed, {failed} failed")
print("=" * 80)
