"""The session's activity records."""
from datetime import datetime

from ...reporting.activity_log import ActivityLog
from .controller import Controller


class ReportController(Controller):
    def routes(self):
        return {'records': self.records, 'records/csv': self.csv}

    def records(self, inputs):
        return {'fields': ActivityLog.FIELDS, 'records': self.services.log.records()}

    def csv(self, inputs):
        return {'name': f'ciphershare-activity-{datetime.now():%Y%m%d-%H%M}.csv',
                'text': self.services.log.to_csv()}
