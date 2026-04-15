import os

sections = {
    '1': ('Remote Work Policy', 
          "All full-time employees who have completed their 90-day probation period are eligible for remote work. "
          "Core Hours: 10:00 AM – 4:00 PM in your local time zone. "
          "Equipment: Company provides laptop, monitor, and keyboard + $75/month stipend for internet/utilities. "
          "Communication: Must be available on Microsoft Teams during core hours with video enabled for meetings. "
          "In-Office: Minimum 2 days per month for team collaboration (1st and 3rd Wednesday). "
          "Contractors and part-time employees need written approval from their department head."),
    '2': ('Leave & Time-Off Policy',
          "Paid Time Off (PTO): 0–2 years tenure: 15 days/year. 2–5 years tenure: 20 days/year. 5+ years tenure: 25 days/year. "
          "Sick Leave: 10 paid days/year (doctor's note required after 3 consecutive days). "
          "Parental Leave: Primary caregiver: 16 weeks paid. Secondary caregiver: 6 weeks paid. Adoption: 12 weeks paid. "
          "Bereavement: 5 days (immediate family), 3 days (extended). Public Holidays: 11 per year."),
    '3': ('Information Security Policy',
          "Password Requirements: Minimum 14 characters with mixed case, numbers, and special characters. "
          "Changed every 90 days. MFA is mandatory for all accounts. "
          "Data Classification Levels: PUBLIC, INTERNAL, CONFIDENTIAL, RESTRICTED. "
          "Key Rules: Company devices for business purposes only. No unauthorized software. "
          "Report security incidents to security@novacorp.com within 1 hour."),
    '4': ('Code of Conduct',
          "Professional Behavior: Treat everyone with respect. Zero tolerance for harassment, discrimination, or bullying. "
          "Conflict of Interest: Must disclose to manager and HR. Gifts: No accepting gifts over $50 from clients/vendors. "
          "Social Media: No sharing confidential company information; don't represent personal opinions as company positions."),
    '5': ('Expense Reimbursement Policy',
          "Approval Thresholds: Under $100 -> Manager. $100–$500 -> Director. Over $500 -> VP. "
           "Travel Allowances: Flights: Economy (domestic), Premium Economy (international 6+ hrs). "
           "Hotels: Up to $200/night domestic, $300/night international. "
           "Meals: Up to $60/day domestic, $80/day international. "
           "Submit via ExpenseTrack within 30 days. Receipts required over $25."),
    '6': ('Performance Review Process',
          "Reviews are bi-annual (June & December) with mid-year check-ins (March & September). "
          "Rating Scale: 5 (Exceptional) to 1 (Below Expectations). "
          "Annual Raises: Rating 5: 8–12% raise. Rating 4: 5–7% raise. Rating 3: 2–4% raise. Rating 2: 0% (development plan). Rating 1: Performance Improvement Plan. "
          "Promotion: Requires Rating 4+ for two consecutive cycles plus skills assessment."),
    '7': ('IT Equipment Policy',
          "Standard Issue: Laptop (refreshed every 3 years). Monitor (one for office + one for home if remote). "
          "Keyboard, mouse, and headset. "
          "BYOD Rules: Personal devices only for email/messaging. Must have approved security software. "
          "No CONFIDENTIAL/RESTRICTED data on personal devices. "
          "Return Policy: All equipment within 5 business days of termination."),
    '8': ('Data Privacy & Compliance',
          "NovaCorp is GDPR compliant. "
          "Data Retention: Employee records: 7 years after termination. Customer data: 5 years after last interaction. "
          "Financial records: 10 years. Emails: 3 years. "
          "Your Rights: Request data access via privacy@novacorp.com (fulfilled within 30 days). "
          "Breach Protocol: Contain -> Notify DPO (2 hrs) -> Assess -> Notify individuals (72 hrs)."),
    '9': ('Health & Safety Guidelines',
          "Mental Health Support: EAP: Free counseling (up to 8 sessions/year). "
          "Stress management workshops. Mental health days: 2 per quarter, no questions asked. "
          "Wellness Benefits: Gym reimbursement: up to $50/month. Annual health screening: fully covered. "
          "On-site flu vaccinations. Ergonomics: Standing desks & ergonomic chairs available through IT."),
    '10': ('Grievance & Dispute Resolution',
           "How to File: HR portal or email hr-grievance@novacorp.com (all confidential). "
           "Resolution Timeline: 1. Informal discussion with manager — 5 days. "
           "2. Formal mediation with HR — 15 days. 3. Grievance Committee review — 30 days. "
           "4. Final appeal to VP — 45 days. "
           "Protections: Strict non-retaliation policy. Whistleblower protection via anonymous hotline: 1-800-NOVA-ETHICS.")
}

policy_text = "NOVACORP COMPANY POLICY HANDBOOK\n"
policy_text += "Document Last Updated: January 1, 2026\n\n"
policy_text += "TABLE OF CONTENTS\n"
for i in range(1, 11):
    policy_text += f"{i}. {sections[str(i)][0]}\n"
policy_text += "\n"

for i in range(1, 11):
    title, body = sections[str(i)]
    policy_text += "=" * 20 + f"\nSECTION {i}: {title}\n" + "=" * 20 + "\n\n"
    body_parts = body.split(". ")
    for j, part in enumerate(body_parts):
        if len(part) > 10:
            part = part.strip()
            if not part.endswith('.'):
                part += '.'
            policy_text += f"{i}.{j+1} {part}\n\n"

with open(os.path.join('policies', 'company_policy.txt'), 'w', encoding='utf-8') as f:
    f.write(policy_text)

print("Policy file regenerated successfully.")
