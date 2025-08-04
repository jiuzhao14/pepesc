import struct
import pickle
import socket
import logging
from ctypes import c_ushort, c_ubyte, c_int, sizeof

# Control parameters of pepesc

# Length of PEP header,
# contains 1 unsigned short and 1 unsigned char,
# including pep packet type and length
PepHeaderLength = sizeof(c_ubyte) + sizeof(c_ushort)

# Flow ID Header Length (message type + flow id + length)
FlowIdHeaderLength = sizeof(c_ushort) + sizeof(c_int) + sizeof(c_ushort)

# The maximum length of the source data that can be filled in the sc-udp package
MsgDataMaxLength = 1411

# class SCPayload's packed length
SCPayloadPackedLength = FlowIdHeaderLength + MsgDataMaxLength

# class parameters in pystreamc.py
PacketSize = SCPayloadPackedLength

# streamc function serialize_packet(): sourceid, repairid, win_s, win_e and syms. And scpacket header length.
ScPacketSize = PacketSize + 4 * sizeof(c_int) + 3 #PepHeaderLength

# UDP receive buffer size
UdpBufSize = ScPacketSize

# Time interval of doing handshake
# If the peer PEPesc does not have any response before timeout, will be considered offline.
# If the times of handshake reaches 10, turn off directly.
HandShakeInterval = 3.0 # sec.
MaxHandShakeTimes = 10

# If the peer PEPesc does not have any response before timeout, will do heartbeat.
# If the times of heartbeat reaches 5, turn off directly.
MaxHeartBeatWaitTime = 10.0 # sec.
HeartBeatInterval = 3.0     # sec.
MaxHeartBeatTimes = 3

# proportion of repaired packets exceeding the required compensation for packet loss rate 
# (ordered decoding delay is proportional to 1/repairExcess)
ExtraRepairRate = 0.02

# max length of PEPesc's buffer queue for enqueue packets
MaxBufferQueueLength = 100

# interval of sending ACK for source packets
SourceAckInterval = 1

# gain of updating cWnd by using max estimate bandwidth
CwndGain = 1.0

# length of time that the estimate bandwidth sample survives in the maxBwFilter
BwWindowPeriod = 60 # sec.

# gain of pacing
PacingGain = 10

# parameters of packet-train bandwidth estimation
ProbeInterval    = 30 # sec.
ProbePacketSize  = ScPacketSize
ProbeTrainLength = 6

# Message types
PepPacketType = {
                # PEPesc sender to receiver
                'HANDSHAKE'        : 0,     # Establish connection between peer PEPesc
                'WAVEHAND'         : 1,     # Close connection between peer PEPesc
                'HEARTBEAT'        : 2,     # Probe peer PEPesc survival status
                'SC_PROTECTED_PKT' : 3,     # Send tcp flows' data
                'PROBE'            : 4,     # probe channel's bandwidth and RTT
                # PEPesc receiver to sender
                'HANDSHAKE_ACK'    : 10,    # ACK for handshake
                'HEARTBEAT_ACK'    : 11,    # ACK for heartbeat
                'SC_DATA_ACK'      : 12,    # ACK for data packets
                'PROBE_ACK'        : 13,    # ACK for probe packets
                'ADVERTISE_BURST'  : 14,    # Report receive buffer overflow
                'DECODE_SUCCESS'   : 15,    # Report that decoding is successful
}

ScProtectedMsg = {
                'REMOTE_REQUEST'   : 100,   # report that remote TCP Point requests connection
                'REMOTE_EXIST'     : 101,   # report that remote TCP Point exists and is connected
                'REMOTE_NOT_EXIST' : 102,   # report that remote TCP Point not exists and connection failed
                'REMOTE_EXIT'      : 103,   # report that remote TCP Point has exited
                'TCP_RAW_DATA'     : 104,   # receive tcp flows' raw data
}

PollChannelMsg = {
                'CONNECT_SUCCESS'  : 1001,  # report that connecting to neighbor successfully
                'CONNECT_FAILED'   : 1002,  # report that connecting to neighbor unsuccessfully
                'NEIGHBOR_EXIT'    : 1003,  # report that neighbor TCP Point has exited
}
# Info packet types
PacketInfoType = {
                'SOURCE_PACKET': 10000,
                'REPAIR_PACKET': 10001
                 }


def ipv4_to_ipv6_mapped(ipv4_address):
    """Convert an IPv4 address to an IPv6-mapped address."""
    try:
        socket.inet_pton(socket.AF_INET6, ipv4_address)
        return ipv4_address  # Already an IPv6 address
    except socket.error:
        pass
    try:
        socket.inet_pton(socket.AF_INET, ipv4_address)
        return f"::ffff:{ipv4_address}"  # Convert to IPv6-mapped address
    except socket.error:
        return ipv4_address  # Not a valid IPv4 address, return as is

def ipv6_to_ipv4_mapped(ipv6_address):
    """Convert an IPv6-mapped address to an IPv4 address."""
    if ipv6_address.startswith("::ffff:"):
        ipv4_part = ipv6_address[7:]
        try:
            socket.inet_pton(socket.AF_INET, ipv4_part)
            return ipv4_part  # Return the IPv4 address
        except socket.error:
            pass
    return ipv6_address  # Not an IPv6-mapped address, return as is

def pack_ip_address(ip_addr):
    """Pack an IP address (IPv6) into bytes."""
    mapped_addr = ipv4_to_ipv6_mapped(ip_addr)
    try:
        return socket.inet_pton(socket.AF_INET6, mapped_addr)
    except socket.error as e:
        raise ValueError(f"Invalid IP address: {ip_addr}") from e
    
def unpack_ip_address(ip_bytes):
    """Unpack bytes into an IP address (IPv6)."""
    try:
        ipv6_addr = socket.inet_ntop(socket.AF_INET6, ip_bytes)
        return ipv6_to_ipv4_mapped(ipv6_addr)
    except socket.error as e:
        raise ValueError(f"Invalid bytes for IP address: {ip_bytes}") from e

class FlowSetupMsg:

    def __init__(self, src_addr=None, dst_addr=None, flow_id=None):
        """FlowSetupMsg is used to setup a flow between two PEPescs.
        It contains the following members:
            - src_addr: source address of the flow, tuple type, (ip, port)
            - dst_addr: destination address of the flow, tuple type, (ip, port)
            - flow_id: flow id of the flow, int type
        """
        self.src_addr = src_addr  # tuple type, (ip, port)
        self.dst_addr = dst_addr  # tuple type, (ip, port)
        self.flow_id  = flow_id   # int type, flow id for the flow
    def packed(self):
        src_ip_bin = pack_ip_address(self.src_addr[0])
        dst_ip_bin = pack_ip_address(self.dst_addr[0])
        if self.flow_id is not None:
            return struct.pack('!HHI', self.src_addr[1], self.dst_addr[1], self.flow_id) + src_ip_bin + dst_ip_bin
        else:
            return struct.pack('!HH', self.src_addr[1], self.dst_addr[1]) + src_ip_bin + dst_ip_bin
    def parse(self, data):
        if len(data) == 40:  # 2 ports (2*2 bytes) + 1 flow_id (4 bytes) + 2 IP addresses (16 bytes each)
            self.src_addr = (None, None)
            self.dst_addr = (None, None)

            self.src_addr = (None, struct.unpack('!H', data[0:2])[0])  # source port
            self.dst_addr = (None, struct.unpack('!H', data[2:4])[0])  # destination port
            self.flow_id = struct.unpack('!I', data[4:8])[0]

            self.src_addr = (unpack_ip_address(data[8:24]), self.src_addr[1])  # source IP
            self.dst_addr = (unpack_ip_address(data[24:40]), self.dst_addr[1])
        elif len(data) == 36:
            self.src_addr = (None, None)
            self.dst_addr = (None, None)
            self.flow_id  = None

            self.src_addr = (None, struct.unpack('!H', data[0:2])[0])  # source port
            self.dst_addr = (None, struct.unpack('!H', data[2:4])[0])  # destination port
            
            self.src_addr = (unpack_ip_address(data[4:20]), self.src_addr[1])  # source IP
            self.dst_addr = (unpack_ip_address(data[20:36]), self.dst_addr[1])
        else:
            raise ValueError(f"Invalid data length for FlowSetupMsg: {len(data)}. Expected 36 or 40 bytes.")
            return False
        return True

class FlowTeardownMsg:

    def __init__(self, flow_id=None):
        """FlowTeardownMsg is used to teardown a flow between two PEPescs.
        It contains the following members:
            - flow_id: flow id of the flow, int type
        """
        self.flow_id = flow_id  # int type, flow id for the flow

    def packed(self):
        return struct.pack('!I', self.flow_id)
    def parse(self, data):
        if len(data) != 4:
            print(f"Error: Invalid data length for FlowTeardownMsg: {len(data)}. Expected 4 bytes.")
            return False
        self.flow_id = struct.unpack('!I', data)[0]
        return True

class PepHeader :
    """ PEPesc's protocol header
        The header contains two int-length members. It must always be packed into a
        bytearray before being sent out via UDP connections. This is required because
        paritial read/write may happen with non-blocking sockets. So header size must be
        constant...
    """
    def __init__(self, mtype=-1) :
        self.mtype  = mtype     # int type
        self.length = 0         # int type (0 if packet has no body)

    def __str__(self) :
        str = 'Packet Type: %d, length: %d' % (self.mtype, self.length)
        return str

    def packed(self) :
        # Can not use struct.pack('BH', self.mtype, self.length), or will get 4 bytes 
        return struct.pack('B', self.mtype) + struct.pack('H', self.length)

    def parse(self, data) :
        if len(data) != PepHeaderLength :
            print("Error: I can't parse an invalid header!")
            self.mtype  = -1
            self.length = 0
            return
        self.mtype  = struct.unpack('B', data[0 : sizeof(c_ubyte)])[0]
        self.length = struct.unpack('H', data[sizeof(c_ubyte) : ])[0]

class SCPayload() :
    def __init__(self, msg=None, tcpSourceAddr=None, tcpDestinationAddr=None, msgData=b"", flow_id=None) :
        """ SCPayload is the payload of the sc-udp packet.
            It contains the following members:
                - msg: message type, int type
                - tcpSourceAddr: source address of TCP connection, tuple type, (ip, port)
                - tcpDestinationAddr: destination address of TCP connection, tuple type, (ip, port)
                - msgData: data of the message, class 'bytes'
                - msgDataLength: length of msgData, int type
        """
        self.msg                = msg                   # int type
        self.tcpSourceAddr      = tcpSourceAddr         # tuple type, (ip, port)
        self.tcpDestinationAddr = tcpDestinationAddr    # tuple type, (ip, port)
        self.msgData            = msgData               # class 'bytes'
        self.msgDataLength      = len(msgData)          # int type
        self.flow_id           = flow_id               # int type, flow id for the message
        self.use_flow_id        = flow_id is not None
        
    def packed(self) :
        if self.use_flow_id:
            filler = ' ' * (MsgDataMaxLength - self.msgDataLength)
            payload = struct.pack('!HIH',
                self.msg,
                self.flow_id,
                self.msgDataLength
            )
            payload += self.msgData
            payload += filler.encode()

            return payload

        else:
            filler = ' ' * (MsgDataMaxLength - self.msgDataLength)
            payload = struct.pack('!HHHH',
                self.msg,
                self.msgDataLength,
                self.tcpSourceAddr[1],  # source port
                self.tcpDestinationAddr[1]  # destination port
            )
            src_bin = pack_ip_address(self.tcpSourceAddr[0])
            dst_bin = pack_ip_address(self.tcpDestinationAddr[0])
            payload += src_bin
            payload += dst_bin
            payload += self.msgData
            payload += filler.encode()

            return payload
    def parse(self, payload) :
        if len(payload) >= 8:
            try:
                msg, flow_id, msgDataLength = struct.unpack('!HIH', payload[0:8])
                self.msg                = msg
                self.flow_id            = flow_id
                self.msgDataLength      = msgDataLength
                self.use_flow_id        = True
                self.msgDataLength      = msgDataLength
                self.msgData            = payload[8:8 + msgDataLength]
                self.tcpSourceAddr      = None
                self.tcpDestinationAddr = None
                return
            except struct.error as e:
                print(f"Error unpacking SCPayload with flow_id: {e}")
                pass
        if len(payload) >= 40:
            try:
                msg, msgDataLength, src_port, dst_port = struct.unpack('!HHHH', payload[0:8])
                src_ip = unpack_ip_address(payload[8:24])
                dst_ip = unpack_ip_address(payload[24:40])
                self.tcpSourceAddr      = (src_ip, src_port)  # source address
                self.tcpDestinationAddr = (dst_ip, dst_port)  # destination address
                if 40 + msgDataLength > len(payload):
                    self.msgData = payload[40:40+self.msgDataLength]
                else:
                    self.msgData = payload[40:]
                    self.msgDataLength = len(self.msgData)
                self.flow_id = None
                self.use_flow_id = False
                return
            except struct.error as e:
                logging.error(f"Failed to parse SCPayload: {e}")
        raise ValueError(f"Invalid payload length for SCPayload: {len(payload)}. Expected at least 8 or 40 bytes.")
    
class PepPacket :
    def __init__(self, header = None, body = None) :
        if not header:
            self.header = PepHeader()
        else:
            self.header = header
        
        self.body = body
    
    def getsize(self) :
        return self.header.length
    
    def packed(self):
        if self.body is None:
            return self.header.packed()
        else :
            self.header.length = len(self.body)
            return (self.header.packed() + self.body)

    def parse(self, data) :
        if len(data) < PepHeaderLength :
            print("Error: len(data)<PepHeaderLength, cannot parse.")
            return
        self.header.parse(data[0 : PepHeaderLength])
        
        # Verify if packet size is correct
        if len(data) != self.header.length + PepHeaderLength :
            print("Error: data length seems not match with header!")
            print("%d, %d" % (len(data), self.header.length + PepHeaderLength))
        
        if self.header.length == 0 :
            #print("The length is 0.")
            return
        else :
            self.body = data[PepHeaderLength : ]


class PacketInfo :
    """ PacketInfo contains the information of the sent packets.
        So the members in the class are as follows:
            - id of the packet sent;
            - type of the packet sent;
            - send time of the packet;
            - the number of another type of packets sent;
            - as of the sending time, the receiver acknowledges the number of packets received;
            - as of the sending time, the sending time of the latest packet acked;
            - as of the sending time, the arrive time of latest ACK.
    """
        
    def __init__(self, pktId=0, pktType=0, sendTime=0.0, anotherPktNum=0, delivered=0, firstSentTime=0.0, deliveredTime=0.0) :
        self.pktId         = pktId
        self.pktType       = pktType
        self.sendTime      = sendTime
        self.anotherPktNum = anotherPktNum
        self.delivered     = delivered
        self.firstSentTime = firstSentTime
        self.deliveredTime = deliveredTime
        
    def update(self, pktId, pktType, sendTime) :
        self.pktId   = pktId
        self.pktType = pktType
        self.sendTime    = sendTime

    def __str__(self) :
        infoStr = 'PacketInfo pktId: %d'   % self.pktId
        infoStr += ' sendTime: %.5f'       % self.sendTime
        infoStr += ' pktType: source packet' if self.pktType == PacketInfoType['SOURCE_PACKET'] else '  pktType: repair packet'
        infoStr += ' anotherPktNum: %d'    % self.anotherPktNum
        infoStr += ' delivered: %d'        % self.delivered
        infoStr += ' firstSentTime: %d'    % self.firstSentTime
        infoStr += ' deliveredTime: %d'    % self.deliveredTime
        return infoStr
    
class InorderACK :
    """ACK is the information that the client feeds back to the sender in real time. 
    The server learns in real time to make decisions based on the status information of the client. 
    So the members in the class are as follows:
        - id of ACK packets;
        - inorder of the decoder;
        - number of source packets;
        - number of repair packets;
        - type of the latest received packet;
        - id of the latest received SOURCE packet;
        - id of the latest received REPAIR packet.
        - local_threshold -total_SendQueue_Packets
    """
    def __init__(self, ackId=0, inorder=-1, sourceNum=0, repairNum=0, latestRecvPktType=-1, latestRecvSourceId=-1, latestRecvRepairId=-1, b_threshold_diff=0) :
        self.ackId    = ackId
        self.inorder  = inorder
        self.nsource  = sourceNum
        self.nrepair  = repairNum
        self.latestRecvPktType  = latestRecvPktType
        self.latestRecvSourceId = latestRecvSourceId
        self.latestRecvRepairId = latestRecvRepairId
        self.b_threshold_diff = b_threshold_diff
            
    def packed(self) :
        return struct.pack('i'*8, self.ackId, self.inorder, self.nsource, self.nrepair, self.latestRecvPktType, self.latestRecvSourceId, self.latestRecvRepairId, self.b_threshold_diff)
        
    def parse(self, data) :
        hdr = struct.unpack('i'*8, data)
        self.ackId    = hdr[0]
        self.inorder  = hdr[1]
        self.nsource  = hdr[2]
        self.nrepair  = hdr[3]
        self.latestRecvPktType  = hdr[4]
        self.latestRecvSourceId = hdr[5]
        self.latestRecvRepairId = hdr[6]
        self.b_threshold_diff   = hdr[7]

    def getPackedSize(self) :
        return len(struct.pack('i'*8, 1, 1, 1, 1, 1, 1, 1, 1))
        
    def __str__(self) :
        infoStr =  'ACK id: %d'     % (self.ackId) 
        infoStr += ' inorder: %d'   % (self.inorder)
        infoStr += ' sourceNum: %d' % (self.nsource)
        infoStr += ' repairNum: %d' % (self.nrepair)
        if self.latestRecvPktType == PacketInfoType['SOURCE_PACKET'] :
            infoStr += ' latestRecvPktType: SOURCE'
        else :
            infoStr += ' latestRecvPktType: REPAIR'
        infoStr += ' latestRecvSourceId: %d' % (self.latestRecvSourceId)
        infoStr += ' latestRecvRepairId: %d' % (self.latestRecvRepairId)
        infoStr += ' b_threshold_diff: %d' % (self.b_threshold_diff)

        return infoStr


