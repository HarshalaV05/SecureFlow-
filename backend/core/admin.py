from django.contrib import admin
from .models import SecurityScan,SecurityFinding

admin.site.register(SecurityScan)
admin.site.register(SecurityFinding)