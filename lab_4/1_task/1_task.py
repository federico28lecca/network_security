from uuid import UUID

from scapy.all import rdpcap
from scapy.layers.bluetooth import (
    ATT_Handle_Value_Notification,
    ATT_Read_By_Type_Response,
    EIR_CompleteLocalName,
)
from scapy.layers.bluetooth4LE import BTLE, BTLE_ADV_IND, BTLE_CONNECT_REQ


def extract_flag(capture_path: str) -> str:
    """Rebuild the ENV-MeetingRoom log from the capture and return its flag."""
    packets = rdpcap(capture_path)

    sensor_address = next(
        advert.AdvA
        for advert in packets.getlayer(BTLE_ADV_IND)
        if EIR_CompleteLocalName in advert
        and advert[EIR_CompleteLocalName].local_name == b"ENV-MeetingRoom"
    )
    request = next(
        req for req in packets.getlayer(BTLE_CONNECT_REQ)
        if req.AdvA == sensor_address
    )
    access_address = int.from_bytes(bytes(request)[12:16], "little")
    connection = packets.getlayer(BTLE).filter(
        lambda packet: packet.access_addr == access_address
    )

    log_uuid = UUID("6e400001-b5a3-f393-e0a9-e50e24dc4179").bytes[::-1]
    declarations = (
        entry.value
        for response in connection.getlayer(ATT_Read_By_Type_Response)
        for entry in response.handles
    )
    declaration = next(value for value in declarations if value[3:] == log_uuid)
    log_handle = int.from_bytes(declaration[1:3], "little")

    fragments: dict[int, bytes] = {}
    for notification in connection.getlayer(ATT_Handle_Value_Notification):
        if notification.gatt_handle == log_handle:
            value = notification.value
            sequence = int.from_bytes(value[:2], "little")
            fragments[sequence] = value[2:]

    log = b"".join(fragments[seq] for seq in sorted(fragments)).decode("utf-8")
    start = log.index("netsec{")
    end = log.index("}", start)
    return log[start:end + 1]


if __name__ == "__main__":
    print(extract_flag("/Users/fede/PycharmProjects/network_security/lab_4/1_task/capture-5.pcap"))