from rest_framework import serializers

class RadiusPostAuthSerializer(serializers.Serializer):
    mac_address = serializers.CharField(max_length=17)
    username = serializers.CharField(max_length=100, required=False, allow_blank=True)
    switch_ip = serializers.IPAddressField()
    port = serializers.CharField(max_length=100, required=False)
    nas_ip = serializers.IPAddressField(required=False)
