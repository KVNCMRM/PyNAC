from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework import status
from rest_framework import serializers
from apps.integrations.ids_handler import IDSAlertHandler

import logging
logger = logging.getLogger(__name__)


class IDSAlertSerializer(serializers.Serializer):
    src_ip    = serializers.IPAddressField()
    dst_ip    = serializers.IPAddressField(required=False)
    signature = serializers.CharField(max_length=500)
    severity  = serializers.IntegerField(min_value=1, max_value=3, default=3)
    timestamp = serializers.CharField(required=False)


class IDSAlertWebhookView(APIView):
    """
    Receives IDS/IPS alerts via REST POST (Suricata EVE HTTP output, Snort barnyard2, etc.)

    POST /api/ids/alert/
    {
        "src_ip": "10.0.0.50",
        "signature": "ET MALWARE Beacon C2",
        "severity": 1
    }
    """

    def post(self, request):
        serializer = IDSAlertSerializer(data=request.data)
        if not serializer.is_valid():
            return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)

        handler = IDSAlertHandler()
        result  = handler.process_alert(serializer.validated_data)

        return Response({
            'status':  'processed',
            'action':  result['action'],
            'device':  result.get('mac'),
        }, status=status.HTTP_200_OK)
