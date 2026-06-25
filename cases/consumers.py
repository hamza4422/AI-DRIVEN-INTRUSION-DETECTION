import json
from channels.generic.websocket import AsyncWebsocketConsumer
from channels.db import database_sync_to_async


class AlertConsumer(AsyncWebsocketConsumer):
    
    async def connect(self):
        self.group_name = 'alerts'

        await self.channel_layer.group_add(
            self.group_name,
            self.channel_name
        )

        await self.accept()

        await self.send(text_data=json.dumps({
            'type'   : 'connection_established',
            'message': 'Connected to alerts stream'
        }))

    async def disconnect(self, close_code):
        await self.channel_layer.group_discard(
            self.group_name,
            self.channel_name
        )

    async def receive(self, text_data):
        try:
            data = json.loads(text_data)
            command = data.get('command')

            if command == 'ping':
                await self.send(text_data=json.dumps({
                    'type': 'pong'
                }))
        except Exception as e:
            await self.send(text_data=json.dumps({
                'type'   : 'error',
                'message': str(e)
            }))

    async def alert_message(self, event):
        
        await self.send(text_data=json.dumps({
            'type' : 'new_alert',
            'data' : event['data']
        }))


class DashboardConsumer(AsyncWebsocketConsumer):
   

    async def connect(self):
        self.group_name = 'dashboard'

        await self.channel_layer.group_add(
            self.group_name,
            self.channel_name
        )

        await self.accept()

        stats = await self.get_current_stats()
        await self.send(text_data=json.dumps({
            'type': 'stats_update',
            'data': stats
        }))

    async def disconnect(self, close_code):
        await self.channel_layer.group_discard(
            self.group_name,
            self.channel_name
        )

    async def stats_update(self, event):
        await self.send(text_data=json.dumps({
            'type': 'stats_update',
            'data': event['data']
        }))

    @database_sync_to_async
    def get_current_stats(self):
        from cases.models import Alert, Case

        return {
            'alerts_total'   : Alert.objects.count(),
            'cases_total'    : Case.objects.count(),
            'cases_open'     : Case.objects.filter(
                case_status__in=['open', 'investigating']
            ).count(),
            'cases_critical' : Case.objects.filter(
                risk_level='critical'
            ).count(),
        } 