import struct
import unittest
import cec_checkpoints as cp

HEADERS = [("Content-Type", cp.MEDIA_TYPE)]
GET = {"operation": "get_checkpoint", "height": 7}
STREAM = {"operation": "stream_checkpoints", "from_height": 7, "limit": 2}


def frame(*, kind=1, status=0, code=0, count=1, next_height=0, tip=0, height=7, block=b' \n{}', commit=b'{} '):
    header = b'CECCHK1\0' + bytes([kind,status]) + struct.pack('>HHHQQ',count,code,0,next_height,tip)
    if not count:
        return header
    return header + struct.pack('>QII',height,len(block),len(commit)) + bytes(range(32)) + bytes([0x55])*32 + struct.pack('>Q',9) + bytes([0xaa])*32 + block + commit


class CurrentCheckpoints(unittest.TestCase):
    def test_independent_golden_original_bytes_and_metadata(self):
        raw = frame()
        result = cp.decode(raw,GET,HEADERS)
        self.assertEqual(result.body_bytes,159)
        record = result.require_page().checkpoints[0]
        self.assertEqual((record.height,record.block,record.commit),(7,b' \n{}',b'{} '))
        self.assertEqual(record.replay,cp.Replay(bytes(range(32)),b'\x55'*32,9,b'\xaa'*32))
        self.assertEqual(cp.data(raw,GET,HEADERS),record)

    def test_every_api_code_including_invalid_request_stays_typed(self):
        for code in range(1,24):
            result=cp.decode(frame(status=1,code=code,count=0),dict(GET,height=0),HEADERS)
            self.assertEqual(result.code,cp.CODES[code])
            with self.assertRaises(cp.ApiError) as error:
                result.require_page()
            self.assertEqual(error.exception.code,cp.CODES[code])
        for code in [0,24,65535]:
            with self.assertRaises(cp.Malformed):
                cp.decode(frame(status=1,code=code,count=0),GET,HEADERS)

    def test_strict_headers_never_enable_old_parser(self):
        for headers in [[],[("Content-Type","application/json")],HEADERS*2,
                        [("Content-Type",cp.MEDIA_TYPE+";q=1")],HEADERS+[("Content-Encoding","gzip")]]:
            with self.assertRaises(cp.Malformed): cp.decode(frame(),GET,headers)
        for raw in [b'{"ok":true,"data":{}}',frame()+b' ',frame()[:-1],b'CECCHK0\0'+frame()[8:]]:
            with self.assertRaises(cp.Malformed): cp.decode(raw,GET,HEADERS)

    def test_counts_order_cursor_and_empty_stream(self):
        raw=frame(kind=2,next_height=8,tip=9)
        self.assertEqual(cp.decode(raw,STREAM,HEADERS).require_page().next_height,8)
        end=frame(kind=2,count=0,next_height=7,tip=6)
        self.assertEqual(cp.decode(end,STREAM,HEADERS).require_page().checkpoints,())
        for raw in [frame(kind=2,next_height=9,tip=9),frame(kind=2,next_height=8,tip=6),
                    frame(kind=2,count=0,next_height=7,tip=7),frame(count=2),frame(kind=2,next_height=8,tip=9,height=8)]:
            with self.assertRaises(cp.Malformed): cp.decode(raw,STREAM,HEADERS)

    def test_current_file_limits_checked_before_slicing(self):
        for offset,size in [(40,cp.MAX_BLOCK+1),(44,cp.MAX_COMMIT+1),(40,0xffffffff)]:
            raw=bytearray(frame())
            struct.pack_into('>I',raw,offset,size)
            with self.assertRaises(cp.Malformed): cp.decode(bytes(raw),GET,HEADERS)
        for position in [9,14]:
            raw=bytearray(frame());raw[position]=2
            with self.assertRaises(cp.Malformed): cp.decode(bytes(raw),GET,HEADERS)
        for request in [dict(GET,height=True),dict(STREAM,limit=17),dict(STREAM,from_height=0)]:
            with self.assertRaises(cp.Malformed): cp.decode(frame(kind=1 if request['operation']=='get_checkpoint' else 2),request,HEADERS)

if __name__ == '__main__':
    unittest.main()
