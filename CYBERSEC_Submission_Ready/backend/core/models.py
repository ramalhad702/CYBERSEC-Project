from django.db import models

# These models use the tables already created by project.sql.
class Asset(models.Model):
    asset_id = models.AutoField(primary_key=True)
    hostname = models.CharField(max_length=100)
    ip_address = models.CharField(max_length=45, unique=True)
    asset_type = models.CharField(max_length=20)
    location = models.CharField(max_length=100, blank=True, null=True)
    criticality_level = models.CharField(max_length=10)
    class Meta:
        managed = False
        db_table = 'Asset'

class Vulnerability(models.Model):
    vuln_id = models.AutoField(primary_key=True)
    cve_code = models.CharField(max_length=20, unique=True)
    description = models.TextField(blank=True, null=True)
    patch_status = models.CharField(max_length=20)
    cvss_score = models.DecimalField(max_digits=3, decimal_places=1)
    class Meta:
        managed = False
        db_table = 'Vulnerability'

class Analyst(models.Model):
    analyst_id = models.AutoField(primary_key=True)
    full_name = models.CharField(max_length=100)
    email = models.CharField(max_length=150, unique=True)
    password_hash = models.CharField(max_length=255)
    role = models.CharField(max_length=10)
    class Meta:
        managed = False
        db_table = 'Analyst'

class Incident(models.Model):
    incident_id = models.AutoField(primary_key=True)
    title = models.CharField(max_length=150)
    description = models.CharField(max_length=500, blank=True, null=True)
    detection_time = models.DateTimeField()
    severity = models.CharField(max_length=10)
    status = models.CharField(max_length=20)
    resolved_date = models.DateTimeField(null=True, blank=True)
    class Meta:
        managed = False
        db_table = 'Incident'
