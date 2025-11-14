"""
Device configuration for PyTorch with Mac GPU (MPS) support
"""
import torch
import sys

def get_device(prefer_mps=True):
    """
    Get the best available device for PyTorch training

    Priority:
    1. CUDA (NVIDIA GPU)
    2. MPS (Mac GPU - M1/M2/M3 chips)
    3. CPU

    Args:
        prefer_mps: If True, prefer MPS over CPU on Mac

    Returns:
        torch.device: The selected device
    """
    if torch.cuda.is_available():
        device = torch.device('cuda')
        device_name = torch.cuda.get_device_name(0)
        print(f"✅ Using CUDA GPU: {device_name}")
        return device

    elif torch.backends.mps.is_available() and prefer_mps:
        device = torch.device('mps')
        print(f"✅ Using Mac GPU (MPS)")
        print(f"   Platform: {sys.platform}")
        return device

    else:
        device = torch.device('cpu')
        print(f"⚠️  Using CPU (GPU not available or disabled)")
        if sys.platform == 'darwin':
            print(f"   Note: If you have an M1/M2/M3 Mac, ensure PyTorch 2.0+ is installed")
        return device

def test_device(device):
    """
    Test device with a simple tensor operation

    Args:
        device: torch.device to test
    """
    print(f"\nTesting device: {device}")

    try:
        # Create test tensors
        x = torch.randn(1000, 1000, device=device)
        y = torch.randn(1000, 1000, device=device)

        # Matrix multiplication
        import time
        start = time.time()
        z = torch.matmul(x, y)
        torch.mps.synchronize() if device.type == 'mps' else None  # Ensure MPS operations complete
        elapsed = time.time() - start

        print(f"✅ Device test passed!")
        print(f"   Matrix multiplication (1000x1000): {elapsed:.4f}s")
        print(f"   Result shape: {z.shape}")
        print(f"   Result device: {z.device}")

        return True

    except Exception as e:
        print(f"❌ Device test failed: {e}")
        return False

def get_device_info():
    """Get detailed device information"""
    info = {
        'cuda_available': torch.cuda.is_available(),
        'mps_available': torch.backends.mps.is_available(),
        'pytorch_version': torch.__version__,
        'platform': sys.platform
    }

    if info['cuda_available']:
        info['cuda_device_count'] = torch.cuda.device_count()
        info['cuda_device_name'] = torch.cuda.get_device_name(0)

    return info

def print_device_info():
    """Print detailed device information"""
    print("\n" + "="*80)
    print("PYTORCH DEVICE INFORMATION")
    print("="*80)

    info = get_device_info()

    print(f"PyTorch version: {info['pytorch_version']}")
    print(f"Platform: {info['platform']}")
    print(f"\nDevice Availability:")
    print(f"  CUDA (NVIDIA GPU): {'✅ Available' if info['cuda_available'] else '❌ Not available'}")
    print(f"  MPS (Mac GPU):     {'✅ Available' if info['mps_available'] else '❌ Not available'}")

    if info['cuda_available']:
        print(f"\nCUDA Details:")
        print(f"  Device count: {info['cuda_device_count']}")
        print(f"  Device name: {info['cuda_device_name']}")

    if info['mps_available']:
        print(f"\nMPS Details:")
        print(f"  Mac GPU acceleration enabled")
        print(f"  Recommended for M1/M2/M3 Mac training")

    if not info['cuda_available'] and not info['mps_available']:
        print(f"\n⚠️  No GPU acceleration available")
        print(f"   Training will use CPU (slower)")
        if info['platform'] == 'darwin':
            print(f"   If you have M1/M2/M3 Mac:")
            print(f"   - Ensure PyTorch 2.0+ is installed")
            print(f"   - Install with: pip install torch torchvision torchaudio")

    print("="*80 + "\n")

def benchmark_devices():
    """Benchmark available devices"""
    print("\n" + "="*80)
    print("DEVICE BENCHMARK")
    print("="*80)

    import time

    # Test matrix sizes
    sizes = [100, 500, 1000, 2000]

    # Get available devices
    devices = [torch.device('cpu')]

    if torch.cuda.is_available():
        devices.append(torch.device('cuda'))

    if torch.backends.mps.is_available():
        devices.append(torch.device('mps'))

    results = {}

    for device in devices:
        print(f"\nBenchmarking {device}...")
        device_results = []

        for size in sizes:
            try:
                x = torch.randn(size, size, device=device)
                y = torch.randn(size, size, device=device)

                # Warmup
                _ = torch.matmul(x, y)

                # Benchmark
                start = time.time()
                for _ in range(10):
                    z = torch.matmul(x, y)

                # Synchronize for accurate timing
                if device.type == 'mps':
                    torch.mps.synchronize()
                elif device.type == 'cuda':
                    torch.cuda.synchronize()

                elapsed = time.time() - start
                device_results.append(elapsed / 10)  # Average time

                print(f"  {size}x{size}: {elapsed/10:.4f}s")

            except Exception as e:
                print(f"  {size}x{size}: Failed ({e})")
                device_results.append(None)

        results[str(device)] = device_results

    # Print summary
    print(f"\n" + "="*80)
    print("BENCHMARK SUMMARY")
    print("="*80)
    print(f"{'Size':<10} {'CPU':<15} {'MPS':<15} {'CUDA':<15}")
    print("-"*80)

    for i, size in enumerate(sizes):
        row = f"{size}x{size:<5}"

        for device in ['cpu', 'mps', 'cuda']:
            if f"cuda:{device}" in results or device in results:
                key = f"cuda:{device}" if device == 'cuda' else device
                if device in [str(d) for d in devices]:
                    val = results.get(device, [None]*len(sizes))[i]
                    row += f"{f'{val:.4f}s' if val else 'N/A':<15}"
                else:
                    row += f"{'N/A':<15}"
            else:
                row += f"{'N/A':<15}"

        print(row)

    print("="*80 + "\n")

def main():
    """Main function to test device configuration"""
    # Print device info
    print_device_info()

    # Get and test best device
    device = get_device()
    test_device(device)

    # Run benchmark
    print("\nWould you like to run a device benchmark? (This may take a few minutes)")
    print("Uncomment the line below to enable benchmarking")
    # benchmark_devices()

if __name__ == "__main__":
    main()
