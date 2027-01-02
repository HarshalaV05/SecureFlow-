
from django.shortcuts import get_object_or_404
from django.conf import settings
from pathlib import Path
from .services.trivy_scanner import run_trivy_scan, save_trivy_findings
from rest_framework.decorators import api_view, permission_classes
from rest_framework.response import Response
from rest_framework import status
from rest_framework.permissions import IsAuthenticated

from .models import SecurityScan


from .serializers import (
    SecurityScanSerializer,
    SecurityFindingSerializer
)

from .services.bandit_scanner import (
    run_bandit_scan,
    save_bandit_findings
)

from .services.gitleaks_scanner import (
    run_gitleaks_scan,
    save_gitleaks_findings
)

from .services.pip_audit_scanner import (
    run_pip_audit_scan,
    save_pip_audit_findings
)


@api_view(['GET'])
def health_check(request):
    return Response({
        "status": "success",
        "message": "SecureFlow backend is running",
        "project": "SecureFlow"
    })


@api_view(['POST'])
@permission_classes([IsAuthenticated])
def submit_security_scan(request):

    serializer = SecurityScanSerializer(data=request.data)

    if serializer.is_valid():
        scan = serializer.save(developer=request.user)

        return Response(
            SecurityScanSerializer(scan).data,
            status=status.HTTP_201_CREATED
        )

    return Response(
        serializer.errors,
        status=status.HTTP_400_BAD_REQUEST
    )


@api_view(['POST'])
@permission_classes([IsAuthenticated])
def run_bandit_api(request, scan_id):

    scan = get_object_or_404(
        SecurityScan,
        id=scan_id,
        developer=request.user
    )

    target_path = Path(settings.BASE_DIR) / "security_tests"

    if not target_path.is_dir():
        return Response(
            {"error": "Security test directory not found"},
            status=status.HTTP_404_NOT_FOUND
        )

    try:
        scan.status = "running"
        scan.save(update_fields=["status"])

        report = run_bandit_scan(target_path)

        count = save_bandit_findings(scan, report)

        scan.status = "completed"
        scan.save(update_fields=["status"])

        return Response(
            {
                "message": "Bandit scan completed successfully",
                "scan_id": scan.id,
                "status": scan.status,
                "total_findings": count
            },
            status=status.HTTP_200_OK
        )

    except Exception as error:
        scan.status = "failed"
        scan.save(update_fields=["status"])

        return Response(
            {"error": str(error)},
            status=status.HTTP_500_INTERNAL_SERVER_ERROR
        )


@api_view(['POST'])
@permission_classes([IsAuthenticated])
def run_gitleaks_api(request, scan_id):

    scan = get_object_or_404(
        SecurityScan,
        id=scan_id,
        developer=request.user
    )

    target_path = Path(settings.BASE_DIR) / "security_tests" / "gitleaks"

    if not target_path.is_dir():
        return Response(
            {"error": "Gitleaks test directory not found"},
            status=status.HTTP_404_NOT_FOUND
        )

    try:
        scan.status = "running"
        scan.save(update_fields=["status"])

        report = run_gitleaks_scan(target_path)

        count = save_gitleaks_findings(scan, report)

        scan.status = "completed"
        scan.save(update_fields=["status"])

        return Response(
            {
                "message": "Gitleaks scan completed successfully",
                "scan_id": scan.id,
                "status": scan.status,
                "total_findings": count
            },
            status=status.HTTP_200_OK
        )

    except Exception as error:
        scan.status = "failed"
        scan.save(update_fields=["status"])

        return Response(
            {"error": str(error)},
            status=status.HTTP_500_INTERNAL_SERVER_ERROR
        )


@api_view(['POST'])
@permission_classes([IsAuthenticated])
def run_pip_audit_api(request, scan_id):

    scan = get_object_or_404(
        SecurityScan,
        id=scan_id,
        developer=request.user
    )

    try:
        scan.status = "running"
        scan.save(update_fields=["status"])

        report = run_pip_audit_scan()

        count = save_pip_audit_findings(scan, report)

        scan.status = "completed"
        scan.save(update_fields=["status"])

        return Response(
            {
                "message": "pip-audit scan completed successfully",
                "scan_id": scan.id,
                "status": scan.status,
                "total_findings": count
            },
            status=status.HTTP_200_OK
        )

    except Exception as error:
        scan.status = "failed"
        scan.save(update_fields=["status"])

        return Response(
            {"error": str(error)},
            status=status.HTTP_500_INTERNAL_SERVER_ERROR
        )


@api_view(['GET'])
@permission_classes([IsAuthenticated])
def get_scan_findings(request, scan_id):

    scan = get_object_or_404(
        SecurityScan,
        id=scan_id,
        developer=request.user
    )

    findings = scan.findings.all()

    serializer = SecurityFindingSerializer(findings, many=True)

    return Response({
        "scan_id": scan.id,
        "repository_url": scan.repository_url,
        "scan_status": scan.status,
        "total_findings": findings.count(),
        "findings": serializer.data
    })

@api_view(["POST"])
@permission_classes([IsAuthenticated])
def run_trivy_api(request, scan_id):

    scan = get_object_or_404(
        SecurityScan,
        id=scan_id,
        developer=request.user
    )

    try:
        scan.status = "running"
        scan.save()

        target_path = Path(settings.BASE_DIR) / "requirements.txt"

        report = run_trivy_scan(target_path)

        total_findings = save_trivy_findings(scan, report)

        scan.status = "completed"
        scan.save()

        return Response({
            "message": "Trivy scan completed successfully",
            "scan_id": scan.id,
            "status": scan.status,
            "total_findings": total_findings
        }, status=status.HTTP_200_OK)

    except Exception as error:

        scan.status = "failed"
        scan.save()

        return Response({
            "message": "Trivy scan failed",
            "error": str(error)
        }, status=status.HTTP_500_INTERNAL_SERVER_ERROR)