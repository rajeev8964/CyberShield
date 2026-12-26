from django.db import migrations


SERVICES = (
    (
        "Cyber Security Services",
        (
            "Website Vulnerability Assessment (VA)",
            "Web Application Penetration Testing (VAPT)",
            "API Security Assessment",
            "WordPress Security",
            "Website Malware Removal",
            "Website Security Audit",
            "SSL Certificate Installation",
            "Web Application Firewall (WAF) Setup",
            "DDoS Protection Setup",
            "Website Security Monitoring",
            "Hacked Website Recovery",
            "Security Configuration & Hardening",
            "Vulnerability Remediation",
            "Cyber Security Consultation",
        ),
    ),
    (
        "Website Development Services",
        (
            "Business Website Development",
            "E-commerce Website Development",
            "Portfolio Website",
            "College & School Website",
            "Hospital Website",
            "Hotel & Travel Website",
            "Custom Web Application",
            "WordPress Development",
            "Frontend & Backend Development",
            "Admin Dashboard Development",
            "API Development & Integration",
            "Payment Gateway Integration",
            "Database Management",
        ),
    ),
    (
        "Website Designing Services",
        (
            "UI/UX Designing",
            "Responsive Website Design",
            "Website Redesigning",
            "Logo Designing",
            "Landing Page Design",
            "Figma Design",
            "Graphic Designing",
            "Mobile-Friendly Design",
        ),
    ),
    (
        "Hosting & Maintenance Services",
        (
            "Domain Registration Assistance",
            "Cloud Hosting",
            "VPS Management",
            "Business Email Setup",
            "Website Backup & Restore",
            "Website Migration",
            "Website Speed Optimization",
            "Server Management",
            "Monthly Website Maintenance",
            "Uptime Monitoring",
        ),
    ),
    (
        "Digital Marketing Services",
        (
            "Search Engine Optimization (SEO)",
            "Google Business Profile Management",
            "Google Ads",
            "Social Media Marketing",
            "Content Writing",
            "Local SEO",
            "Website Analytics",
        ),
    ),
)


def seed_service_directory(apps, schema_editor):
    ServiceEntry = apps.get_model("business", "ServiceEntry")
    order = 0
    for category, names in SERVICES:
        for name in names:
            order += 1
            ServiceEntry.objects.get_or_create(
                name=name,
                defaults={
                    "category": category,
                    "is_active": True,
                    "display_order": order,
                },
            )


class Migration(migrations.Migration):
    dependencies = [("business", "0002_adminnotification")]
    operations = [migrations.RunPython(seed_service_directory, migrations.RunPython.noop)]
