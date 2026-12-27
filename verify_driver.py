"""Run with Python 3, unicorn 2.1.4 and pyelftools 0.32. No USB needed."""
from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_INTR
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R7, UC_ARM_REG_LR, UC_ARM_REG_SP
from unicorn.arm64_const import UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3, UC_ARM64_REG_X8, UC_ARM64_REG_LR, UC_ARM64_REG_SP


def check(abi, error, name, fd=42, interface=0):
    wide = abi == "arm64-v8a"
    arch = UC_ARCH_ARM64 if wide else UC_ARCH_ARM
    a, b, c, d, nr, link, sp = (
        (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3, UC_ARM64_REG_X8, UC_ARM64_REG_LR, UC_ARM64_REG_SP)
        if wide else (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R7, UC_ARM_REG_LR, UC_ARM_REG_SP))
    cpu = Uc(arch, UC_MODE_ARM)
    base = 0x100000
    cpu.mem_map(base, 0x20000)
    with open("lib/" + abi + "/libdriver.so", "rb") as stream:
        elf = ELFFile(stream)
        for seg in elf.iter_segments():
            if seg["p_type"] == "PT_LOAD":
                cpu.mem_write(base + seg["p_vaddr"], seg.data())
        entry = elf.get_section_by_name(".dynsym").get_symbol_by_name("Java_local_bike_report_Driver_query")[0]["st_value"]
    for reg, value in [(a,0), (b,0), (c,fd), (d,interface), (link,base+0x18000), (sp,base+0x1f000)]:
        cpu.reg_write(reg, value)
    calls = []

    def mock_ioctl(vm, interrupt, unused):
        calls.append(vm.reg_read(nr))
        assert calls == [29 if wide else 54]
        assert vm.reg_read(a) == fd and vm.reg_read(b) == 0x41045508
        ptr = vm.reg_read(c)
        assert int.from_bytes(vm.mem_read(ptr, 4), "little") == interface
        assert vm.mem_read(ptr+4, 256) == bytes(256)
        vm.mem_write(ptr+4, name)
        vm.reg_write(a, error & ((1 << (64 if wide else 32))-1))

    cpu.hook_add(UC_HOOK_INTR, mock_ioctl)
    cpu.emu_start(base + entry, base + 0x18000, count=5000)
    result = cpu.reg_read(a) if wide else cpu.reg_read(a) | (cpu.reg_read(b) << 32)
    expected = error or int.from_bytes(name[:7], "little")
    assert result == expected % (1 << 64), (abi, result, expected)
    assert len(calls) == (0 if fd < 0 or interface > 255 else 1)


for platform in ("armeabi-v7a", "arm64-v8a"):
    for driver in (b"usbfs", b"usbhid", b"longdriver"):
        check(platform, 0, driver)
    for status in (-61, -13, -25, -19, -16):
        check(platform, status, b"")
    check(platform, -22, b"", fd=-1)
    check(platform, -22, b"", interface=256)
    print(platform, "passed")
