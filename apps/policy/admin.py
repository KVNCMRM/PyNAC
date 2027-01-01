from django.contrib import admin
from .models import Policy, PolicyRule


class PolicyRuleInline(admin.TabularInline):
    model = PolicyRule
    extra = 1


@admin.register(Policy)
class PolicyAdmin(admin.ModelAdmin):
    list_display = ('name', 'priority', 'action', 'vlan_id', 'is_active')
    list_filter = ('action', 'is_active')
    search_fields = ('name', 'description')
    inlines = [PolicyRuleInline]
