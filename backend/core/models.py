
from django.db import models
from django.contrib.auth.models import User


class SecurityScan(models.Model):

    STATUS_CHOICES = [
        ("pending", "Pending"),
        ("running", "Running"),
        ("completed", "Completed"),
        ("failed", "Failed"),
    ]

    repository_url = models.URLField(max_length=500)

    status = models.CharField(
        max_length=20,
        choices=STATUS_CHOICES,
        default="pending"
    )

    developer = models.ForeignKey(
        User,
        on_delete=models.CASCADE,
        related_name="security_scans"
    )

    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"{self.repository_url} - {self.status}"
class SecurityFinding(models.Model):

    SEVERITY_CHOICES = [
        ("LOW", "Low"),
        ("MEDIUM", "Medium"),
        ("HIGH", "High"),
        ("UNDEFINED", "Undefined"),
        ("CRITICAL", "Critical"),
    ]

    scan = models.ForeignKey(
        SecurityScan,
        on_delete=models.CASCADE,
        related_name="findings"
    )

    tool = models.CharField(max_length=50, default="Bandit")

    issue_id = models.CharField(max_length=20)

    severity = models.CharField(
        max_length=20,
        choices=SEVERITY_CHOICES
    )

    confidence = models.CharField(max_length=20)

    file_path = models.CharField(max_length=500)

    line_number = models.PositiveIntegerField()

    description = models.TextField()

    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"{self.issue_id} - {self.severity}"