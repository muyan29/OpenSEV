# OpenSEV

A third-party repository that allows you to compile and run your custom SEV-SNP firmware on AMD Milan-series processors (EPYC 7003).

## Modifications

Compared with the [official Genoa firmware](https://github.com/amd/AMD-ASPFW/), our modifications include:

- Completed the missing header files in the original repository, including constants and data structures, through reverse analysis of the official binary firmware.
- Adapted the firmware to Milan-series processors through reverse analysis.
- Added support for compiling with the GCC toolchain instead of ARM Compiler.

## Build

You need to install the `arm-none-eabi-gcc` toolchain, and then run:

```
make
```

You can specify information in the header, for example:

```
make FW_VERSION=0x01013718 FW_SPL=0x0000000f
```

## Run Your Custom Firmware

AMD-SP was originally designed to prevent firmware that is not signed by AMD from running. However, you can now use [MilanLaunchy](https://github.com/muyan29/MilanLaunchy) to run the SEV-SNP firmware you compiled on the AMD-SP. You can update from the official firmware to this version using the SEV(-SNP) ABI.

## Verification

The following is a quick use case to verify that you are indeed running the firmware you compiled.

You can modify the implementation of the `sev_mcmd_platform_status` command to return a constant of your choice, such as `1234`, and compile again. 

```c
sev_status_t sev_mcmd_platform_status(sev_t *sev, sev_mcmd_t *cmd)
{
//...
    ps->config_flags = sev->sev.config_flags;
    ps->build_id = SEV_BUILD_ID;
    ps->guest_count = sev->sev.guest_count;

//...
   ps->guest_count = 1234;

end:
    return status;
}
```

Then use the `sevctl` tool to run `show guests` to trigger `sev_mcmd_platform_status`:

```
sudo /home/sevctl/target/debug/sevctl show guests
1234
```

## Limitations

Due to architectural differences between Genoa and Milan, as well as limitations in our reverse engineering process, some functionalities in the code may be incomplete implementations.

# License

This repository is a modified version from [AMD SEV firmware source code](https://github.com/amd/AMD-ASPFW/) for 4th Generation AMD EPYC processors. It is distributed under the AMD Secure
Encrypted Virtualization (SEV) Firmware License.  See [LICENSE.md](https://github.com/amd/AMD-ASPFW/blob/main/LICENSE.md).

