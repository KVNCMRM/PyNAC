from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework import status
from apps.core.models import Device, Switch, Log
from apps.policy.models import Policy
from .serializers import RadiusPostAuthSerializer
import logging

logger = logging.getLogger(__name__)

class RadiusPostAuthView(APIView):
    def post(self, request):
        serializer = RadiusPostAuthSerializer(data=request.data)
        if not serializer.is_valid():
            return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)

        data = serializer.validated_data
        mac = data['mac_address']
        switch_ip = data['switch_ip']
        
        # Find Switch
        switch = Switch.objects.filter(ip_address=switch_ip).first()
        
        # Find or Create Device
        device, created = Device.objects.get_or_create(
            mac_address=mac,
            defaults={'switch': switch, 'port': data.get('port', '')}
        )
        
        # Policy Evaluation Logic
        decision = self.evaluate_policies(device)
        
        # Prepare RADIUS Response
        radius_response = self.prepare_radius_response(decision)
        
        # Log the event
        Log.objects.create(
            device=device,
            switch=switch,
            action_taken=decision['action'].upper(),
            message=f"Radius Post-Auth query for {mac}. Decision: {decision['action']}"
        )

        return Response(radius_response, status=status.HTTP_200_OK)

    def evaluate_policies(self, device):
        """
        Iterates through active policies in priority order to find a match.
        """
        policies = Policy.objects.filter(is_active=True).order_by('priority')
        
        for policy in policies:
            match = True
            for rule in policy.rules.all():
                # Simple attribute matching
                attr_value = getattr(device, rule.attribute, None)
                if not attr_value:
                    match = False
                    break
                
                if rule.operator == 'eq' and attr_value != rule.value:
                    match = False
                    break
                elif rule.operator == 'contains' and rule.value not in attr_value:
                    match = False
                    break
                # TODO: Add regex and other operators
            
            if match:
                return {'action': policy.action, 'vlan': policy.vlan_id}
        
        # Default fallback
        return {'action': 'deny', 'vlan': None}

    def prepare_radius_response(self, decision):
        if decision['action'] == 'permit':
            return {
                "control:Auth-Type": "Accept",
                "reply:Tunnel-Type": "VLAN",
                "reply:Tunnel-Medium-Type": "IEEE-802",
                "reply:Tunnel-Pvt-Group-ID": str(decision['vlan'] or 1)
            }
        elif decision['action'] == 'isolate':
            return {
                "control:Auth-Type": "Accept",
                "reply:Tunnel-Type": "VLAN",
                "reply:Tunnel-Medium-Type": "IEEE-802",
                "reply:Tunnel-Pvt-Group-ID": str(decision['vlan'])
            }
        else:
            return {
                "control:Auth-Type": "Reject"
            }
