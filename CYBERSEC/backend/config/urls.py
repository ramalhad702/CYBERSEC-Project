from django.urls import path
from core import views

urlpatterns = [
    path('', views.dashboard, name='dashboard'),
    path('login/', views.login_view, name='login'),
    path('register/', views.register_view, name='register'),
    path('logout/', views.logout_view, name='logout'),
    path('assets/', views.records, {'kind': 'assets'}, name='assets'),
    path('vulnerabilities/', views.records, {'kind': 'vulnerabilities'}, name='vulnerabilities'),
    path('incidents/', views.records, {'kind': 'incidents'}, name='incidents'),
    path('<str:kind>/add/', views.record_edit, name='record_add'),
    path('<str:kind>/<int:pk>/edit/', views.record_edit, name='record_edit'),
    path('<str:kind>/<int:pk>/delete/', views.record_delete, name='record_delete'),
    path('links/', views.links_view, name='links'),
    path('events/', views.events_view, name='events'),
    path('history/', views.history_view, name='history'),
    path('reports/', views.reports_view, name='reports'),
]
