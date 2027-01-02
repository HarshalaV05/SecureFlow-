from rest_framework import serializers
from .models import SecurityScan, SecurityFinding

class SecurityFindingSerializer(serializers.ModelSerializer):
    class Meta:
        model = SecurityFinding
        fields = [
            'id',
            'scan',
            'tool',
            'issue_id',
            'severity',
            'confidence',
            'file_path',
            'line_number',
            'description',
            'created_at'
        ]


class SecurityScanSerializer(serializers.ModelSerializer):

    class Meta:
        model = SecurityScan
        fields = [
            'id',
            'repository_url',
            'status',
            'developer',
            'created_at'
        ]
        read_only_fields = ['id', 'status', 'developer', 'created_at']