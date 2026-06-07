import sys
import pickle
import os

def predict_packet(port, size, count):
    """
    Classify network traffic
    Returns: app type and whether to block
    """
    port = int(port)
    size = int(size)
    count = int(count)

    # App classification
    if port == 443 and size > 5000:
        app = "YouTube/Streaming"
        block = False
    elif port == 443 and size > 1000:
        app = "Google/HTTPS"
        block = False
    elif port == 80:
        app = "HTTP Traffic"
        block = False
    elif port == 53:
        app = "DNS Query"
        block = False
    elif port == 22:
        app = "SSH"
        block = True   # Block SSH by default
    elif count > 100 and size > 100000:
        app = "Suspicious Heavy Traffic"
        block = True   # Block suspicious traffic
    else:
        app = "Other"
        block = False

    return app, block

if __name__ == "__main__":
    if len(sys.argv) < 4:
        print("Usage: python predict.py <port> <size> <count>")
        sys.exit(1)

    port  = sys.argv[1]
    size  = sys.argv[2]
    count = sys.argv[3]

    app, block = predict_packet(port, size, count)

    print(f"App: {app}")
    print(f"Block: {'YES' if block else 'NO'}")