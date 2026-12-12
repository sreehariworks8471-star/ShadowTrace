"""Synthetic telemetry only. No network traffic or login attempts are made."""
from datetime import datetime, timezone, timedelta
from .core import CONNECT, CLOSE, FAIL, SUCCESS, COMMAND


def events(start=None, cycle=0):
    start = start or datetime.now(timezone.utc)
    ips = ['192.0.2.10','198.51.100.23','203.0.113.42']
    sequence = [(0,CONNECT,0,''), (1,CONNECT,1,''), (2,FAIL,0,'demo'),
                (3,FAIL,0,'demo'),(4,FAIL,0,'guest'),(5,FAIL,1,'guest'),
                (6,FAIL,0,'demo'),(7,FAIL,0,'demo'),(8,SUCCESS,1,'guest'),
                (9,COMMAND,1,''),(10,CONNECT,2,''),(11,FAIL,2,'test'),
                (12,CLOSE,1,''),(13,CLOSE,0,''),(14,CLOSE,2,'')]
    for seconds,event,index,user in sequence:
        yield {'eventid':event,'timestamp':(start+timedelta(seconds=seconds)).isoformat(),
               'src_ip':ips[index], 'session':f'demo-{cycle:04}-{index}', 'username':user}
