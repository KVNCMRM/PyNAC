import unittest

from django.test import TestCase
from django.urls import reverse

from apps.core.models import Credential, Device, Log, Switch
from apps.policy.models import Policy, PolicyRule


class RadiusPostAuthEndpointTests(TestCase):
    """Tests for POST /api/radius/post-auth/, the FreeRADIUS post-auth hook."""

    MAC = '00:11:22:33:44:55'
    SWITCH_IP = '192.0.2.10'

    def setUp(self):
        self.url = reverse('radius_post_auth')
        self.credential = Credential.objects.create(name='lab-creds')
        self.switch = Switch.objects.create(
            name='lab-switch', ip_address=self.SWITCH_IP, credentials=self.credential,
        )

    def post(self, **overrides):
        payload = {'mac_address': self.MAC, 'switch_ip': self.SWITCH_IP}
        payload.update(overrides)
        return self.client.post(self.url, payload, content_type='application/json')

    def make_permit_policy(self, vlan_id=None):
        policy = Policy.objects.create(
            name='allow-lab', action='permit', priority=10, vlan_id=vlan_id,
        )
        PolicyRule.objects.create(
            policy=policy, attribute='mac_address', operator='eq', value=self.MAC,
        )
        return policy

    # Input validation

    def test_missing_mac_address_returns_400_and_creates_nothing(self):
        response = self.client.post(
            self.url, {'switch_ip': self.SWITCH_IP}, content_type='application/json',
        )

        self.assertEqual(response.status_code, 400)
        self.assertIn('mac_address', response.json())
        self.assertEqual(Device.objects.count(), 0)

    def test_invalid_switch_ip_returns_400(self):
        response = self.post(switch_ip='not-an-ip')

        self.assertEqual(response.status_code, 400)
        self.assertIn('switch_ip', response.json())
        self.assertEqual(Device.objects.count(), 0)

    # Decisions returned to RADIUS

    def test_no_matching_policy_rejects(self):
        response = self.post()

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {'control:Auth-Type': 'Reject'})

    def test_permit_without_vlan_uses_vlan_1(self):
        self.make_permit_policy(vlan_id=None)

        response = self.post()

        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual(body['control:Auth-Type'], 'Accept')
        self.assertEqual(body['reply:Tunnel-Pvt-Group-ID'], '1')
        self.assertEqual(body['reply:Tunnel-Type'], 'VLAN')
        self.assertEqual(body['reply:Tunnel-Medium-Type'], 'IEEE-802')

    def test_isolate_returns_the_policy_vlan(self):
        policy = self.make_permit_policy(vlan_id=50)
        policy.action = 'isolate'
        policy.save()

        response = self.post()

        self.assertEqual(response.json()['control:Auth-Type'], 'Accept')
        self.assertEqual(response.json()['reply:Tunnel-Pvt-Group-ID'], '50')

    @unittest.expectedFailure
    def test_isolate_without_vlan_does_not_send_the_string_none(self):
        # Known gap: an isolate policy with no vlan_id sends str(None) == "None"
        # as the VLAN group. Expected to fail until the view handles it.
        policy = self.make_permit_policy(vlan_id=None)
        policy.action = 'isolate'
        policy.save()

        response = self.post()

        self.assertNotEqual(response.json().get('reply:Tunnel-Pvt-Group-ID'), 'None')

    # Side effects: device record and audit log

    def test_new_device_is_linked_to_switch_and_port(self):
        self.post(port='Gi1/0/5')

        device = Device.objects.get(mac_address=self.MAC)
        self.assertEqual(device.switch, self.switch)
        self.assertEqual(device.port, 'Gi1/0/5')

    def test_repeat_request_reuses_the_existing_device(self):
        self.post()
        self.post()

        self.assertEqual(Device.objects.filter(mac_address=self.MAC).count(), 1)

    def test_each_request_writes_one_log_entry_with_the_decision(self):
        self.make_permit_policy()

        self.post()

        log = Log.objects.get()
        self.assertEqual(log.action_taken, 'PERMIT')
        self.assertEqual(log.switch, self.switch)
        self.assertIn(self.MAC, log.message)
        self.assertIn('permit', log.message)

    def test_rejected_request_logs_deny(self):
        self.post()

        self.assertEqual(Log.objects.get().action_taken, 'DENY')
