import pandas as pd
import numpy as np
import warnings
import logging
import matplotlib.pyplot as plt


warnings.filterwarnings("ignore")
logging.getLogger("scapy").setLevel(logging.ERROR)

from sklearn.preprocessing import RobustScaler
from scapy.all import *
from scapy.layers.inet import IP, TCP, UDP

conf.use_pcap = False
conf.use_npcap = False


class PCAPFeatureExtractor:
    def __init__(self):
        self.flows = defaultdict(self._create_flow_dict)

    def _create_flow_dict(self):
        return {
            'packet_sizes': [],
            'packet_times': [],
            'packet_directions': [],
            'start_time': None,
            'last_time': None,
            'protocol': None,
            'src_ip': None,
            'dst_ip': None,
            'src_port': None,
            'dst_port': None,
            'total_bytes_fwd': 0,
            'total_bytes_bwd': 0,
            'total_packets_fwd': 0,
            'total_packets_bwd': 0,
            'tcp_flags': {'syn': 0, 'ack': 0, 'fin': 0, 'rst': 0, 'psh': 0, 'urg': 0}
        }

    def extract_features_from_pcap(self, pcap_file, label=None):
        try:
            packets = sniff(offline=pcap_file, store=True, quiet=True)
            self.flows = defaultdict(self._create_flow_dict)

            for packet in packets:
                if IP in packet:
                    self._process_packet(packet)

            features_list = []
            for flow_id, flow_data in self.flows.items():
                total_packets = flow_data['total_packets_fwd'] + flow_data['total_packets_bwd']
                if total_packets >= 2:
                    features = self._calculate_flow_features(flow_id, flow_data)
                    features['source_file'] = os.path.basename(pcap_file)
                    if label:
                        features['label'] = label
                    features_list.append(features)

            return features_list

        except Exception as e:
            return []

    def _process_packet(self, packet):
        try:
            ip_layer = packet[IP]
            src_ip = ip_layer.src
            dst_ip = ip_layer.dst
            timestamp = float(packet.time)
            packet_size = len(packet)

            if TCP in packet:
                protocol = 6
                src_port = packet[TCP].sport
                dst_port = packet[TCP].dport
                flags = packet[TCP].flags
            elif UDP in packet:
                protocol = 17
                src_port = packet[UDP].sport
                dst_port = packet[UDP].dport
                flags = 0
            else:
                return

            if (src_ip, src_port) < (dst_ip, dst_port):
                flow_id = f"{src_ip}:{src_port}-{dst_ip}:{dst_port}-{protocol}"
                direction = 0
            else:
                flow_id = f"{dst_ip}:{dst_port}-{src_ip}:{src_port}-{protocol}"
                direction = 1

            flow = self.flows[flow_id]

            if flow['start_time'] is None:
                flow['start_time'] = timestamp
                flow['protocol'] = 'TCP' if protocol == 6 else 'UDP'
                if direction == 0:
                    flow['src_ip'] = src_ip
                    flow['dst_ip'] = dst_ip
                    flow['src_port'] = src_port
                    flow['dst_port'] = dst_port
                else:
                    flow['src_ip'] = dst_ip
                    flow['dst_ip'] = src_ip
                    flow['src_port'] = dst_port
                    flow['dst_port'] = src_port

            flow['last_time'] = timestamp
            flow['packet_sizes'].append(packet_size)
            flow['packet_times'].append(timestamp)
            flow['packet_directions'].append(direction)

            if direction == 0:
                flow['total_bytes_fwd'] += packet_size
                flow['total_packets_fwd'] += 1
            else:
                flow['total_bytes_bwd'] += packet_size
                flow['total_packets_bwd'] += 1

            if protocol == 6:
                if flags & 0x02: flow['tcp_flags']['syn'] += 1
                if flags & 0x10: flow['tcp_flags']['ack'] += 1
                if flags & 0x01: flow['tcp_flags']['fin'] += 1
                if flags & 0x04: flow['tcp_flags']['rst'] += 1
                if flags & 0x08: flow['tcp_flags']['psh'] += 1
                if flags & 0x20: flow['tcp_flags']['urg'] += 1

        except:
            pass

    def _calculate_flow_features(self, flow_id, flow):
        duration = max(flow['last_time'] - flow['start_time'], 0.000001)
        total_packets = flow['total_packets_fwd'] + flow['total_packets_bwd']
        total_bytes = flow['total_bytes_fwd'] + flow['total_bytes_bwd']

        fwd_sizes = [s for i, s in enumerate(flow['packet_sizes']) if flow['packet_directions'][i] == 0]
        bwd_sizes = [s for i, s in enumerate(flow['packet_sizes']) if flow['packet_directions'][i] == 1]

        times = flow['packet_times']
        if len(times) > 1:
            iat = np.diff(times)
            fwd_iat = [iat[i] for i in range(len(iat)) if flow['packet_directions'][i] == 0]
            bwd_iat = [iat[i] for i in range(len(iat)) if flow['packet_directions'][i] == 1]
        else:
            iat = [0]
            fwd_iat = [0]
            bwd_iat = [0]

        features = {
            'flow_id': flow_id,
            'protocol': flow['protocol'],
            'src_port': flow['src_port'],
            'dst_port': flow['dst_port'],
            'duration': round(duration, 6),
            'total_packets': total_packets,
            'total_packets_fwd': flow['total_packets_fwd'],
            'total_packets_bwd': flow['total_packets_bwd'],
            'total_bytes': total_bytes,
            'total_bytes_fwd': flow['total_bytes_fwd'],
            'total_bytes_bwd': flow['total_bytes_bwd'],
            'packets_per_sec': round(total_packets / duration, 2),
            'bytes_per_sec': round(total_bytes / duration, 2),
            'fwd_packet_size_mean': round(np.mean(fwd_sizes), 2) if fwd_sizes else 0,
            'fwd_packet_size_std': round(np.std(fwd_sizes), 2) if fwd_sizes else 0,
            'fwd_packet_size_max': max(fwd_sizes) if fwd_sizes else 0,
            'fwd_packet_size_min': min(fwd_sizes) if fwd_sizes else 0,
            'bwd_packet_size_mean': round(np.mean(bwd_sizes), 2) if bwd_sizes else 0,
            'bwd_packet_size_std': round(np.std(bwd_sizes), 2) if bwd_sizes else 0,
            'bwd_packet_size_max': max(bwd_sizes) if bwd_sizes else 0,
            'bwd_packet_size_min': min(bwd_sizes) if bwd_sizes else 0,
            'iat_mean': round(np.mean(iat), 6) if len(iat) > 0 else 0,
            'iat_std': round(np.std(iat), 6) if len(iat) > 0 else 0,
            'iat_max': round(np.max(iat), 6) if len(iat) > 0 else 0,
            'iat_min': round(np.min(iat), 6) if len(iat) > 0 else 0,
            'fwd_iat_mean': round(np.mean(fwd_iat), 6) if fwd_iat else 0,
            'fwd_iat_std': round(np.std(fwd_iat), 6) if fwd_iat else 0,
            'fwd_iat_max': round(np.max(fwd_iat), 6) if fwd_iat else 0,
            'fwd_iat_min': round(np.min(fwd_iat), 6) if fwd_iat else 0,
            'bwd_iat_mean': round(np.mean(bwd_iat), 6) if bwd_iat else 0,
            'bwd_iat_std': round(np.std(bwd_iat), 6) if bwd_iat else 0,
            'bwd_iat_max': round(np.max(bwd_iat), 6) if bwd_iat else 0,
            'bwd_iat_min': round(np.min(bwd_iat), 6) if bwd_iat else 0,
            'ratio_fwd_bwd_packets': round(flow['total_packets_fwd'] / max(flow['total_packets_bwd'], 1), 2),
            'ratio_fwd_bwd_bytes': round(flow['total_bytes_fwd'] / max(flow['total_bytes_bwd'], 1), 2),
            'syn_count': flow['tcp_flags']['syn'],
            'ack_count': flow['tcp_flags']['ack'],
            'fin_count': flow['tcp_flags']['fin'],
            'rst_count': flow['tcp_flags']['rst'],
            'psh_count': flow['tcp_flags']['psh'],
            'urg_count': flow['tcp_flags']['urg'],
        }

        return features


def process_all_pcaps(input_folder, output_csv='traffic_features.csv'):
    extractor = PCAPFeatureExtractor()
    all_features = []

    pcap_files = []
    for ext in ['.pcap', '.pcapng', '.cap']:
        pcap_files.extend([f for f in os.listdir(input_folder) if f.endswith(ext)])

    if not pcap_files:
        return None

    for filename in pcap_files:
        filepath = os.path.join(input_folder, filename)
        label = filename.split('_')[0].split('-')[0].lower()
        features = extractor.extract_features_from_pcap(filepath, label)
        all_features.extend(features)

    if all_features:
        df = pd.DataFrame(all_features)
        output_path = os.path.join(input_folder, output_csv)
        df.to_csv(output_path, index=False)
        return df
    else:
        return None


def process_test_pcaps():
    BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    PCAP_TEST_FOLDER = os.path.join(BASE_DIR, "PCAP_test")
    OUTPUT_TEST_FILE = os.path.join(BASE_DIR, "models_stage", "traffic_features_test.csv")

    if not os.path.exists(PCAP_TEST_FOLDER):
        return None

    df_test = process_all_pcaps(PCAP_TEST_FOLDER, OUTPUT_TEST_FILE)

    if df_test is None:
        return None

    df_test = df_test.drop(
        columns=['flow_id', 'source_file', 'src_port', 'dst_port', 'label'],
        errors='ignore'
    )

    if 'protocol' in df_test.columns:
        df_test = pd.get_dummies(df_test, columns=['protocol'])

    df_test['total_packets'] = np.log1p(df_test['total_packets'])
    df_test['duration'] = np.log1p(df_test['duration'])

    models_stage_dir = os.path.dirname(os.path.abspath(__file__))
    scaler_path = os.path.join(models_stage_dir, 'robust_scaler.pkl')

    if not os.path.exists(scaler_path):
        return None

    import joblib
    scaler = joblib.load(scaler_path)

    numeric_cols = [
        col for col in df_test.select_dtypes(include=[np.number]).columns
        if not col.startswith('protocol_')
    ]

    df_test[numeric_cols] = scaler.transform(df_test[numeric_cols])

    dropped_features_path = os.path.join(models_stage_dir, "dropped_correlated_features.csv")
    if os.path.exists(dropped_features_path):
        dropped_features = pd.read_csv(dropped_features_path)['dropped_correlated_features'].tolist()
        df_test = df_test.drop(columns=dropped_features, errors='ignore')

    low_var_path = os.path.join(models_stage_dir, "low_variance_features.csv")
    if os.path.exists(low_var_path):
        low_var_features = pd.read_csv(low_var_path)['low_variance_features'].tolist()
        df_test = df_test.drop(columns=low_var_features, errors='ignore')

    train_columns_path = os.path.join(models_stage_dir, "training_columns.csv")
    if os.path.exists(train_columns_path):
        train_columns = pd.read_csv(train_columns_path)['columns'].tolist()

        for col in train_columns:
            if col not in df_test.columns:
                df_test[col] = 0

        df_test = df_test[train_columns]

    os.makedirs(os.path.dirname(OUTPUT_TEST_FILE), exist_ok=True)
    df_test.to_csv(OUTPUT_TEST_FILE, index=False)

    return df_test


def process_training_pcaps_with_saving():
    BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    PCAP_FOLDER = os.path.join(BASE_DIR, "PCAP_train")
    OUTPUT_FILE = os.path.join(BASE_DIR, "models_stage", "traffic_features.csv")

    if not os.path.exists(PCAP_FOLDER):
        return None

    df = process_all_pcaps(PCAP_FOLDER, OUTPUT_FILE)

    if df is None:
        return None

    df = df.drop(
        columns=['flow_id', 'source_file', 'src_port', 'dst_port', 'label'],
        errors='ignore'
    )

    if 'protocol' in df.columns:
        df = pd.get_dummies(df, columns=['protocol'])

    df['total_packets'] = np.log1p(df['total_packets'])
    df['duration'] = np.log1p(df['duration'])

    numeric_cols = [
        col for col in df.select_dtypes(include=[np.number]).columns
        if not col.startswith('protocol_')
    ]

    scaler = RobustScaler()
    df[numeric_cols] = scaler.fit_transform(df[numeric_cols])

    models_stage_dir = os.path.dirname(os.path.abspath(__file__))
    import joblib
    joblib.dump(scaler, os.path.join(models_stage_dir, 'robust_scaler.pkl'))

    corr_matrix = df.corr().abs()

    plt.figure(figsize=(12, 10))
    plt.imshow(corr_matrix, cmap='coolwarm', aspect='auto')
    plt.colorbar()
    plt.title("Correlation Matrix")
    plt.savefig(os.path.join(models_stage_dir, "correlation_matrix.png"), dpi=300)
    plt.close()

    threshold = 0.9
    upper = corr_matrix.where(np.triu(np.ones(corr_matrix.shape), k=1).astype(bool))
    to_drop = set()

    for col in upper.columns:
        highly_corr = upper.index[upper[col] > threshold].tolist()
        for row in highly_corr:
            if row not in to_drop:
                to_drop.add(col)

    pd.DataFrame({'dropped_correlated_features': list(to_drop)}).to_csv(
        os.path.join(models_stage_dir, "dropped_correlated_features.csv"), index=False
    )

    df = df.drop(columns=list(to_drop), errors='ignore')

    low_variance_cols = [
        col for col in df.columns
        if df[col].std() < 1e-5
    ]

    pd.DataFrame({'low_variance_features': low_variance_cols}).to_csv(
        os.path.join(models_stage_dir, "low_variance_features.csv"), index=False
    )

    df = df.drop(columns=low_variance_cols)

    pd.DataFrame({'columns': df.columns.tolist()}).to_csv(
        os.path.join(models_stage_dir, "training_columns.csv"), index=False
    )

    df.to_csv(OUTPUT_FILE, index=False)

    return df


if __name__ == "__main__":
    train_df = process_training_pcaps_with_saving()

    if train_df is not None:
        test_df = process_test_pcaps()