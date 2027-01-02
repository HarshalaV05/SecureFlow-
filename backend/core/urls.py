
from django.urls import path
from . import views

urlpatterns = [
    path('health/', views.health_check, name='health_check'),

    path('scans/', views.submit_security_scan, name='submit_security_scan'),

    path(
        'scans/<int:scan_id>/run-bandit/',
        views.run_bandit_api,
        name='run_bandit_api'
    ),

    path(
        'scans/<int:scan_id>/run-gitleaks/',
        views.run_gitleaks_api,
        name='run_gitleaks_api'
    ),

    path(
        'scans/<int:scan_id>/run-pip-audit/',
        views.run_pip_audit_api,
        name='run_pip_audit_api'
    ),

    path(
        'scans/<int:scan_id>/run-trivy/',
        views.run_trivy_api,
        name='run_trivy_api'
    ),

    path(
        'scans/<int:scan_id>/findings/',
        views.get_scan_findings,
        name='get_scan_findings'
    ),
]
