
import json
import re
from datetime import datetime, date
from decimal import Decimal, InvalidOperation
from functools import wraps
from urllib.request import Request, urlopen
from urllib.error import URLError, HTTPError

from django.conf import settings
from django.contrib import messages
from django.contrib.auth.hashers import check_password, make_password
from django.db import connection, IntegrityError, DatabaseError
from django.http import HttpResponseForbidden
from django.shortcuts import render, redirect, get_object_or_404
from django.utils import timezone
from django.views.decorators.http import require_POST

from .models import Analyst, Asset, Vulnerability, Incident


ASSET_TYPES = ['Server', 'Workstation', 'Router', 'Firewall', 'Other']
LEVELS = ['Low', 'Medium', 'High', 'Critical']
PATCHES = ['Unpatched', 'In Progress', 'Patched']
STATUSES = ['Open', 'In-Progress', 'Resolved', 'False-Positive']

CONFIG = {
    'assets': {
        'model': Asset,
        'key': 'asset_id',
        'title': 'Assets',
        'fields': [
            ('hostname', 'Hostname', 'text', []),
            ('ip_address', 'IP address', 'text', []),
            ('asset_type', 'Asset type', 'select', ASSET_TYPES),
            ('location', 'Location', 'text', []),
            ('criticality_level', 'Criticality', 'select', LEVELS),
        ]
    },
    'vulnerabilities': {
        'model': Vulnerability,
        'key': 'vuln_id',
        'title': 'Vulnerabilities',
        'fields': [
            ('cve_code', 'CVE code', 'text', []),
            ('description', 'Description', 'text', []),
            ('patch_status', 'Patch status', 'select', PATCHES),
            ('cvss_score', 'CVSS score', 'number', []),
        ]
    },
    'incidents': {
        'model': Incident,
        'key': 'incident_id',
        'title': 'Incidents',
        'fields': [
            ('title', 'Title', 'text', []),
            ('description', 'Description', 'text', []),
            ('detection_time', 'Detection time', 'datetime-local', []),
            ('severity', 'Severity', 'select', LEVELS),
            ('status', 'Status', 'select', STATUSES),
        ]
    },
}


def user_for(request):
    user_id = request.session.get('analyst_id')
    if not user_id:
        return None
    return Analyst.objects.filter(analyst_id=user_id).first()


def logged_in(view):
    @wraps(view)
    def wrapper(request, *args, **kwargs):
        user = user_for(request)
        if user is None:
            return redirect('login')
        request.current_user = user
        return view(request, *args, **kwargs)
    return wrapper


def page(request, template, **context):
    return render(request, template, {
        'me': request.current_user,
        **context
    })


def query(sql, params=None):
    with connection.cursor() as cursor:
        cursor.execute(sql, params or [])
        columns = [col[0] for col in cursor.description]
        return [dict(zip(columns, row)) for row in cursor.fetchall()]


def error_text(exc):
    text = str(exc).lower()

    if 'duplicate' in text or '1062' in text:
        return 'This value already exists (for example, a duplicate IP or CVE code).'

    if 'cannot be deleted' in text:
        return 'This Critical asset has vulnerabilities that are not patched and cannot be deleted.'

    if 'future' in text:
        return 'The discovery date cannot be in the future.'

    if 'chk_cvss' in text:
        return 'The CVSS score must be between 0 and 10.'

    if 'chk_cve' in text:
        return 'Enter a CVE like CVE-2026-1234.'

    if 'foreign key' in text or '1452' in text:
        return 'Choose a valid asset, incident, vulnerability, or analyst.'

    return 'The database could not save this change. Please check your inputs.'


def login_view(request):
    if user_for(request):
        return redirect('dashboard')

    if request.method == 'POST':
        email = request.POST.get('email', '').strip()
        password = request.POST.get('password', '')

        user = Analyst.objects.filter(email__iexact=email).first()

        if user and check_password(password, user.password_hash):
            request.session.flush()
            request.session['analyst_id'] = user.analyst_id
            request.session.set_expiry(8 * 60 * 60)
            return redirect('dashboard')

        messages.error(request, 'Incorrect email or password.')

    return render(request, 'login.html')


def register_view(request):
    if request.method == 'POST':
        name = request.POST.get('name', '').strip()
        email = request.POST.get('email', '').strip()
        password = request.POST.get('password', '')
        code = request.POST.get('code', '')

        if not name or not email or not re.fullmatch(
            r'[^@\s]+@[^@\s]+\.[^@\s]+', email
        ):
            messages.error(request, 'Enter a name and valid email address.')

        elif len(password) < 10:
            messages.error(request, 'Password must be at least 10 characters.')

        elif code != settings.REGISTRATION_CODE:
            messages.error(request, 'Incorrect registration code.')

        else:
            try:
                Analyst.objects.create(
                    full_name=name,
                    email=email,
                    password_hash=make_password(password),
                    role='Analyst'
                )

                messages.success(
                    request,
                    'Account created. You can now sign in.'
                )
                return redirect('login')

            except IntegrityError:
                messages.error(request, 'This email is already registered.')

    return render(request, 'register.html')


@require_POST
@logged_in
def logout_view(request):
    request.session.flush()
    return redirect('login')


@logged_in
def dashboard(request):
    counts = {
        'Assets': Asset.objects.count(),
        'Vulnerabilities': Vulnerability.objects.count(),
        'Incidents': Incident.objects.count(),
        'Open incidents': Incident.objects.filter(
            status__in=['Open', 'In-Progress']
        ).count(),
    }

    recent = Incident.objects.order_by('-detection_time')[:6]

    return page(
        request,
        'dashboard.html',
        counts=counts,
        recent=recent
    )


def can_add(user, kind):
    if kind == 'assets':
        return user.role == 'Admin'

    if kind == 'vulnerabilities':
        return user.role in ('Admin', 'Analyst')

    return user.role in ('Admin', 'Manager', 'Analyst')


def can_edit(user, kind, item=None):
    if kind == 'assets':
        return user.role == 'Admin'

    if kind == 'vulnerabilities':
        return user.role in ('Admin', 'Analyst')

    if user.role in ('Admin', 'Manager'):
        return True

    if item is None:
        return False

    return user.role == 'Analyst' and query(
        '''
        SELECT analyst_id
        FROM Incident_Assignment
        WHERE incident_id=%s AND analyst_id=%s
        ''',
        [item.incident_id, user.analyst_id]
    ) != []


def can_delete(user, kind):
    return user.role == 'Admin'


@logged_in
def records(request, kind):
    if kind not in CONFIG:
        return HttpResponseForbidden('Unknown section')

    conf = CONFIG[kind]
    items = conf['model'].objects.all().order_by(conf['key'])

    search = request.GET.get('q', '').strip()

    if search:
        from django.db.models import Q

        if kind == 'assets':
            items = items.filter(
                Q(hostname__icontains=search) |
                Q(ip_address__icontains=search)
            )

        elif kind == 'vulnerabilities':
            items = items.filter(cve_code__icontains=search)

        else:
            items = items.filter(title__icontains=search)

    # Additional filters requested in the project proposal (Assets page).
    selected_type = request.GET.get('asset_type', '').strip()
    selected_criticality = request.GET.get('criticality', '').strip()
    if kind == 'assets':
        if selected_type in ASSET_TYPES:
            items = items.filter(asset_type=selected_type)
        if selected_criticality in LEVELS:
            items = items.filter(criticality_level=selected_criticality)

    columns = [f[0] for f in conf['fields']]
    data = []

    for item in items[:300]:
        data.append({
            'id': getattr(item, conf['key']),
            'values': [
                getattr(item, field)
                for field in columns
            ],
            'editable': can_edit(request.current_user, kind, item)
        })

    return page(
        request,
        'records.html',
        kind=kind,
        conf=conf,
        rows=data,
        search=search,
        selected_type=selected_type if kind == 'assets' else '',
        selected_criticality=selected_criticality if kind == 'assets' else '',
        asset_types=ASSET_TYPES if kind == 'assets' else [],
        criticality_levels=LEVELS if kind == 'assets' else [],
        can_add=can_add(request.current_user, kind),
        can_delete=can_delete(request.current_user, kind)
    )


def clean_form(kind, data, old=None):
    values = {}

    for field, label, control, choices in CONFIG[kind]['fields']:
        raw = str(data.get(field, '')).strip()

        if choices:
            if raw not in choices:
                raise ValueError('Choose a valid ' + label.lower() + '.')

            values[field] = raw

        elif field == 'cvss_score':
            try:
                number = Decimal(raw)
            except InvalidOperation:
                raise ValueError('Enter a CVSS score between 0 and 10.')

            if not Decimal('0') <= number <= Decimal('10'):
                raise ValueError('CVSS score must be between 0 and 10.')

            values[field] = number

        elif field == 'cve_code':
            if not re.fullmatch(r'CVE-[0-9]{4}-[0-9]{4,}', raw):
                raise ValueError('CVE must look like CVE-2026-1234.')

            values[field] = raw

        elif field == 'detection_time':
            try:
                values[field] = datetime.strptime(
                    raw,
                    '%Y-%m-%dT%H:%M'
                )
            except ValueError:
                raise ValueError('Enter a valid detection date and time.')

        else:
            if not raw and field not in ('location', 'description'):
                raise ValueError(label + ' is required.')

            values[field] = raw or None

    if kind == 'incidents':
        if old is None:
            values['status'] = 'Open'

        if values['status'] == 'Resolved' and (
            old is None or old.status != 'Resolved'
        ):
            values['resolved_date'] = timezone.now()

        elif values['status'] != 'Resolved':
            values['resolved_date'] = None

    return values


@logged_in
def record_edit(request, kind, pk=None):
    if kind not in CONFIG:
        return HttpResponseForbidden('Unknown section')

    conf = CONFIG[kind]

    obj = (
        get_object_or_404(conf['model'], pk=pk)
        if pk is not None
        else None
    )

    allowed = (
        can_edit(request.current_user, kind, obj)
        if obj
        else can_add(request.current_user, kind)
    )

    if not allowed:
        return HttpResponseForbidden(
            'You do not have permission to perform this action.'
        )

    values = {
        f[0]: getattr(obj, f[0]) if obj else ''
        for f in conf['fields']
    }

    if obj and kind == 'incidents':
        values['detection_time'] = obj.detection_time.strftime(
            '%Y-%m-%dT%H:%M'
        )

    if request.method == 'POST':
        values = {
            f[0]: request.POST.get(f[0], '')
            for f in conf['fields']
        }

        try:
            if (
                kind == 'incidents'
                and obj
                and request.current_user.role == 'Analyst'
            ):
                status = request.POST.get('status', '')

                if status not in STATUSES:
                    raise ValueError('Choose a valid incident status.')

                cleaned = {
                    'status': status,
                    'resolved_date': (
                        timezone.now()
                        if status == 'Resolved' and obj.status != 'Resolved'
                        else (
                            obj.resolved_date
                            if status == 'Resolved'
                            else None
                        )
                    )
                }

            else:
                cleaned = clean_form(kind, request.POST, obj)

            target = obj or conf['model']()

            for field, value in cleaned.items():
                setattr(target, field, value)

            target.save()

            messages.success(request, 'Record saved successfully.')
            return redirect(kind)

        except ValueError as exc:
            messages.error(request, str(exc))

        except (IntegrityError, DatabaseError) as exc:
            messages.error(request, error_text(exc))

    fields = []

    for field, label, control, options in conf['fields']:
        if (
            obj
            and kind == 'incidents'
            and request.current_user.role == 'Analyst'
            and field != 'status'
        ):
            continue

        fields.append({
            'name': field,
            'label': label,
            'type': control,
            'options': options,
            'value': (
                values.get(field)
                if values.get(field) is not None
                else ''
            ),
            'readonly': bool(
                obj
                and kind == 'incidents'
                and request.current_user.role == 'Analyst'
                and field != 'status'
            )
        })

    return page(
        request,
        'form.html',
        kind=kind,
        title=('Edit ' if obj else 'Add ') + conf['title'][:-1],
        fields=fields
    )


@require_POST
@logged_in
def record_delete(request, kind, pk):
    if kind not in CONFIG:
        return HttpResponseForbidden('Unknown section')

    if not can_delete(request.current_user, kind):
        return HttpResponseForbidden(
            'Only Admin can delete records.'
        )

    obj = get_object_or_404(CONFIG[kind]['model'], pk=pk)

    try:
        obj.delete()
        messages.success(request, 'Record deleted.')

    except (DatabaseError, IntegrityError) as exc:
        messages.error(request, error_text(exc))

    return redirect(kind)


@logged_in
def links_view(request):
    if request.method == 'POST':
        action = request.POST.get('action')

        try:
            if action == 'asset_vuln':
                if request.current_user.role not in ('Admin', 'Analyst'):
                    return HttpResponseForbidden()

                asset_id = int(request.POST['asset_id'])
                vuln_id = int(request.POST['vuln_id'])
                discovered = date.fromisoformat(
                    request.POST['discovered_date']
                )

                if discovered > date.today():
                    raise ValueError(
                        'Discovery date cannot be in the future.'
                    )

                with connection.cursor() as cursor:
                    cursor.execute(
                        '''
                        INSERT INTO Asset_Vulnerability
                        (asset_id, vuln_id, discovered_date)
                        VALUES (%s, %s, %s)
                        ''',
                        [asset_id, vuln_id, discovered]
                    )

            elif action == 'incident_asset':
                if request.current_user.role not in ('Admin', 'Manager'):
                    return HttpResponseForbidden()

                with connection.cursor() as cursor:
                    cursor.execute(
                        '''
                        INSERT INTO Incident_Asset
                        (incident_id, asset_id)
                        VALUES (%s, %s)
                        ''',
                        [
                            int(request.POST['incident_id']),
                            int(request.POST['asset_id'])
                        ]
                    )

            elif action == 'assignment':
                if request.current_user.role not in ('Admin', 'Manager'):
                    return HttpResponseForbidden()

                with connection.cursor() as cursor:
                    cursor.execute(
                        '''
                        INSERT INTO Incident_Assignment
                        (incident_id, analyst_id)
                        VALUES (%s, %s)
                        ''',
                        [
                            int(request.POST['incident_id']),
                            int(request.POST['analyst_id'])
                        ]
                    )

            else:
                raise ValueError('Choose an action.')

            messages.success(request, 'Relationship saved.')

        except (ValueError, KeyError):
            messages.error(
                request,
                'Choose valid values and a valid date.'
            )

        except (IntegrityError, DatabaseError) as exc:
            messages.error(request, error_text(exc))

        return redirect('links')

    return page(
        request,
        'links.html',
        assets=Asset.objects.all(),
        vulns=Vulnerability.objects.all(),
        incidents=Incident.objects.all(),
        analysts=Analyst.objects.all(),

        av=query(
            '''
            SELECT
                a.asset_id,
                a.hostname,
                v.vuln_id,
                v.cve_code,
                av.discovered_date
            FROM Asset_Vulnerability av
            JOIN Asset a ON a.asset_id = av.asset_id
            JOIN Vulnerability v ON v.vuln_id = av.vuln_id
            ORDER BY a.asset_id, v.vuln_id
            '''
        ),

        assigns=query(
            '''
            SELECT
                i.incident_id,
                i.title,
                a.analyst_id,
                a.full_name,
                ia.assigned_date
            FROM Incident_Assignment ia
            JOIN Incident i ON i.incident_id = ia.incident_id
            JOIN Analyst a ON a.analyst_id = ia.analyst_id
            ORDER BY ia.assigned_date DESC
            '''
        ),

        ia=query(
            '''
            SELECT
                i.incident_id,
                i.title,
                a.asset_id,
                a.hostname
            FROM Incident_Asset ia
            JOIN Incident i ON i.incident_id = ia.incident_id
            JOIN Asset a ON a.asset_id = ia.asset_id
            ORDER BY i.incident_id, a.asset_id
            '''
        ),

        can_link=request.current_user.role in ('Admin', 'Analyst'),
        can_assign=request.current_user.role in ('Admin', 'Manager')
    )


@logged_in
def events_view(request):
    return page(
        request,
        'simple_table.html',
        title='Security Events',

        rows=query(
            '''
            SELECT
                se.event_id AS `Event ID`,
                se.event_type AS `Event type`,
                se.event_time AS `Event time`,
                se.source_ip AS `Source IP`,
                a.asset_id AS `Asset ID`,
                a.hostname AS `Asset`,
                i.incident_id AS `Incident ID`,
                i.title AS `Related incident`
            FROM Security_Event se
            JOIN Asset a ON a.asset_id = se.asset_id
            LEFT JOIN Incident i
                ON i.incident_id = se.incident_id
            ORDER BY se.event_time DESC, se.event_id DESC
            '''
        )
    )


@logged_in
def history_view(request):
    # History ID = one status change
    # Incident ID = one security incident
    # Multiple history rows can share the same incident ID.

    incidents = Incident.objects.all().order_by('-incident_id')
    selected_id = request.GET.get('incident_id', '').strip()

    selected = None
    params = []
    where = ''

    if selected_id:
        if not selected_id.isdecimal():
            messages.error(request, 'Select a valid incident ID.')
            return redirect('history')

        selected = get_object_or_404(
            Incident,
            pk=int(selected_id)
        )

        where = ' WHERE h.incident_id = %s'
        params = [selected.incident_id]

    rows = query(
        '''
        SELECT
            h.history_id,
            h.incident_id,
            i.title AS incident_title,
            h.old_status,
            h.new_status,
            h.changed_at
        FROM Incident_Status_History h
        JOIN Incident i ON i.incident_id = h.incident_id
        '''
        + where +
        '''
        ORDER BY h.changed_at DESC, h.history_id DESC
        ''',
        params
    )

    return page(
        request,
        'history.html',
        rows=rows,
        incidents=incidents,
        selected=selected
    )


@logged_in
def reports_view(request):
    report = None
    error = ''

    try:
        req = Request(
            settings.PHP_REPORT_URL,
            headers={'X-Cybersec-Key': settings.PHP_SHARED_KEY}
        )

        with urlopen(req, timeout=7) as resp:
            report = json.loads(resp.read().decode('utf-8'))

    except (URLError, HTTPError, ValueError, OSError):
        error = (
            'PHP reports are unavailable. '
            'Check Apache, PHP configuration, and the reporting key.'
        )

    return page(
        request,
        'reports.html',
        report=report,
        report_error=error
    )
