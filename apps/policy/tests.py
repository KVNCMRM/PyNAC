import unittest

from django.test import TestCase

from apps.api.views import RadiusPostAuthView
from apps.core.models import Device
from apps.policy.models import Policy, PolicyRule


class EvaluatePoliciesTests(TestCase):
    """Tests for the policy matching done by RadiusPostAuthView.evaluate_policies."""

    def setUp(self):
        self.view = RadiusPostAuthView()
        self.device = Device.objects.create(
            mac_address='00:11:22:33:44:55',
            vendor='Cisco Systems',
            hostname='lab-laptop-01',
        )

    def make_policy(self, name, action='permit', priority=100, vlan_id=None,
                    is_active=True, rules=()):
        policy = Policy.objects.create(
            name=name, action=action, priority=priority,
            vlan_id=vlan_id, is_active=is_active,
        )
        for attribute, operator, value in rules:
            PolicyRule.objects.create(
                policy=policy, attribute=attribute, operator=operator, value=value,
            )
        return policy

    def test_no_policies_falls_back_to_deny(self):
        result = self.view.evaluate_policies(self.device)

        self.assertEqual(result, {'action': 'deny', 'vlan': None})

    def test_eq_rule_matches_exact_value(self):
        self.make_policy('allow-mac', action='permit',
                         rules=[('mac_address', 'eq', '00:11:22:33:44:55')])

        result = self.view.evaluate_policies(self.device)

        self.assertEqual(result, {'action': 'permit', 'vlan': None})

    def test_eq_rule_rejects_different_value(self):
        self.make_policy('allow-other-mac', action='permit',
                         rules=[('mac_address', 'eq', 'AA:BB:CC:DD:EE:FF')])

        result = self.view.evaluate_policies(self.device)

        self.assertEqual(result, {'action': 'deny', 'vlan': None})

    def test_contains_rule_matches_substring(self):
        self.make_policy('cisco-vendor', action='permit',
                         rules=[('vendor', 'contains', 'Cisco')])

        result = self.view.evaluate_policies(self.device)

        self.assertEqual(result, {'action': 'permit', 'vlan': None})

    def test_contains_rule_rejects_missing_substring(self):
        self.make_policy('hp-vendor', action='permit',
                         rules=[('vendor', 'contains', 'HP')])

        result = self.view.evaluate_policies(self.device)

        self.assertEqual(result, {'action': 'deny', 'vlan': None})

    def test_rule_on_empty_device_attribute_does_not_match(self):
        self.device.hostname = ''
        self.device.save()
        self.make_policy('any-hostname', action='permit',
                         rules=[('hostname', 'contains', 'lab')])

        result = self.view.evaluate_policies(self.device)

        self.assertEqual(result, {'action': 'deny', 'vlan': None})

    def test_all_rules_must_match(self):
        self.make_policy('mac-and-wrong-vendor', action='permit', rules=[
            ('mac_address', 'eq', '00:11:22:33:44:55'),
            ('vendor', 'contains', 'HP'),
        ])

        result = self.view.evaluate_policies(self.device)

        self.assertEqual(result, {'action': 'deny', 'vlan': None})

    def test_policy_matches_when_every_rule_matches(self):
        self.make_policy('mac-and-vendor', action='permit', rules=[
            ('mac_address', 'eq', '00:11:22:33:44:55'),
            ('vendor', 'contains', 'Cisco'),
        ])

        result = self.view.evaluate_policies(self.device)

        self.assertEqual(result, {'action': 'permit', 'vlan': None})

    def test_lower_priority_number_wins_over_creation_order(self):
        self.make_policy('later-permit', action='permit', priority=200,
                         rules=[('vendor', 'contains', 'Cisco')])
        self.make_policy('early-isolate', action='isolate', priority=10,
                         vlan_id=99, rules=[('vendor', 'contains', 'Cisco')])

        result = self.view.evaluate_policies(self.device)

        self.assertEqual(result, {'action': 'isolate', 'vlan': 99})

    def test_inactive_policy_is_ignored(self):
        self.make_policy('disabled-permit', action='permit', is_active=False,
                         rules=[('vendor', 'contains', 'Cisco')])

        result = self.view.evaluate_policies(self.device)

        self.assertEqual(result, {'action': 'deny', 'vlan': None})

    def test_isolate_policy_returns_its_vlan(self):
        self.make_policy('quarantine', action='isolate', vlan_id=50,
                         rules=[('mac_address', 'eq', '00:11:22:33:44:55')])

        result = self.view.evaluate_policies(self.device)

        self.assertEqual(result, {'action': 'isolate', 'vlan': 50})

    def test_policy_without_rules_matches_every_device(self):
        # Documents current behaviour: an active policy with no rules matches
        # every device. If that should change, update this test with the change.
        self.make_policy('catch-all', action='permit')

        result = self.view.evaluate_policies(self.device)

        self.assertEqual(result, {'action': 'permit', 'vlan': None})

    # Known gap: PolicyRule offers 'regex' and 'starts' operators, but
    # evaluate_policies only implements 'eq' and 'contains'. Any other operator
    # leaves match=True, so these rules match every device. The two tests below
    # are marked expectedFailure until the operators are implemented.

    @unittest.expectedFailure
    def test_regex_rule_rejects_non_matching_device(self):
        self.make_policy('regex-other-oui', action='permit',
                         rules=[('mac_address', 'regex', r'^AA:BB:')])

        result = self.view.evaluate_policies(self.device)

        self.assertEqual(result, {'action': 'deny', 'vlan': None})

    @unittest.expectedFailure
    def test_starts_rule_rejects_non_matching_device(self):
        self.make_policy('starts-other-oui', action='permit',
                         rules=[('mac_address', 'starts', 'AA:BB:')])

        result = self.view.evaluate_policies(self.device)

        self.assertEqual(result, {'action': 'deny', 'vlan': None})
