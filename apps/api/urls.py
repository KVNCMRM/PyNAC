from django.urls import path
from .views import RadiusPostAuthView
from .ids_views import IDSAlertWebhookView

urlpatterns = [
    path('radius/post-auth/', RadiusPostAuthView.as_view(), name='radius_post_auth'),
    path('ids/alert/',        IDSAlertWebhookView.as_view(), name='ids_alert_webhook'),
]
