//! The docker CLI, Compose and buildx versions Kiri ships (bundled in
//! Kiri.app, downloaded by Kiri Lite), each with the SHA-256 it must match.
//! Shared with xtask, so both always agree.

#![allow(dead_code)]

pub const DOCKER_CLI: (&str, &str) = ("29.9.2", "ea8a2ce5ac31f9f5f3fb711a7a485e1e46cc7a69798a629a70306f6e6af25b7a");
pub const COMPOSE: (&str, &str) = ("v5.8.0", "008b8fcf6c6d60340f5796626a0f0d51c042085793a9b1653343011727140b71");
pub const BUILDX: (&str, &str) = ("v0.38.1", "6f20ba2437865311ef99015bf5d1039c3c8e4d2177c1c64aa41b134b5ecd3012");

/// Grype, Anchore's image scanner (Builds → Security): the Apple Silicon
/// tarball from GitHub, `grype` inside. Downloaded on the first scan.
pub const GRYPE: (&str, &str) = ("0.120.1", "cf97957fa467d25575ec2cc3228289f391ea51cf88b9cffc5f83dc03d4cbc732");

pub fn grype_url(v: &str) -> String {
    format!("https://github.com/anchore/grype/releases/download/v{v}/grype_{v}_darwin_arm64.tar.gz")
}

/// The same Grype for Linux, x86-64 and arm64: the engine scans in WSL for
/// Windows' window, where Kiri's store is.
pub const LINUX_GRYPE: (&str, &str) = ("0.120.1", "0a9ee97ef5ae2ee953b0a80098105052e846cdbe319a57d808b519c33cd1343d");
pub const LINUX_ARM64_GRYPE: (&str, &str) = ("0.120.1", "29f47391dc283aa79fcc38e65224cd61f64dec0ecfd0db7074128ebf8ff23514");

pub fn linux_grype_url(v: &str, arch: &str) -> String {
    format!("https://github.com/anchore/grype/releases/download/v{v}/grype_{v}_linux_{arch}.tar.gz")
}

/// The static docker CLI for Apple Silicon; the binary is `docker/docker` inside.
pub fn docker_url(v: &str) -> String {
    format!("https://download.docker.com/mac/static/stable/aarch64/docker-{v}.tgz")
}

pub fn compose_url(v: &str) -> String {
    format!("https://github.com/docker/compose/releases/download/{v}/docker-compose-darwin-aarch64")
}

pub fn buildx_name(v: &str) -> String {
    format!("buildx-{v}.darwin-arm64")
}

pub fn buildx_url(v: &str) -> String {
    format!("https://github.com/docker/buildx/releases/download/{v}/{}", buildx_name(v))
}

/// The same versions for Intel Macs, bundled in the Intel Kiri.app
/// (`cargo xtask app --arch x86_64`). Compose and buildx are GitHub's asset
/// digests; the docker tarball as download.docker.com served it.
pub const X86_DOCKER_CLI: (&str, &str) = ("29.9.2", "089c3f618df88bdef4f1257d9d604499136a1ec5168b67d194c260acad2b522f");
pub const X86_COMPOSE: (&str, &str) = ("v5.8.0", "5c41cd573c549dc66abb03c5b29d6d4dfaae206b2e79848d1c32482bb2a3b416");
pub const X86_BUILDX: (&str, &str) = ("v0.38.1", "76e7a809cc98d34a4c1b7db23feac673def5b8dcdddd9e713ef26598689aa796");
pub const X86_GRYPE: (&str, &str) = ("0.120.1", "5313004ccbc524c8757521dc3913f1edf4309f56bef06a2fb2d0c0eeade7cc62");

/// Which Mac a download is for: Apple Silicon or Intel.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MacArch {
    Arm64,
    X86_64,
}

impl MacArch {
    /// The Mac this binary is built for.
    pub const HOST: MacArch = if cfg!(target_arch = "x86_64") { MacArch::X86_64 } else { MacArch::Arm64 };

    /// docker CLI, Compose, buildx: (version, SHA-256).
    pub fn tools(self) -> [(&'static str, &'static str); 3] {
        match self {
            MacArch::Arm64 => [DOCKER_CLI, COMPOSE, BUILDX],
            MacArch::X86_64 => [X86_DOCKER_CLI, X86_COMPOSE, X86_BUILDX],
        }
    }

    pub const fn grype(self) -> (&'static str, &'static str) {
        match self {
            MacArch::Arm64 => GRYPE,
            MacArch::X86_64 => X86_GRYPE,
        }
    }

    /// Compose's name for the architecture (`aarch64`, `x86_64`), which is
    /// also download.docker.com's.
    pub fn compose_arch(self) -> &'static str {
        match self {
            MacArch::Arm64 => "aarch64",
            MacArch::X86_64 => "x86_64",
        }
    }

    /// Go's name (`arm64`, `amd64`): buildx's and Grype's.
    pub fn go_arch(self) -> &'static str {
        match self {
            MacArch::Arm64 => "arm64",
            MacArch::X86_64 => "amd64",
        }
    }

    /// The static docker CLI; the binary is `docker/docker` inside.
    pub fn docker_url(self, v: &str) -> String {
        format!("https://download.docker.com/mac/static/stable/{}/docker-{v}.tgz", self.compose_arch())
    }

    pub fn compose_url(self, v: &str) -> String {
        format!("https://github.com/docker/compose/releases/download/{v}/docker-compose-darwin-{}", self.compose_arch())
    }

    pub fn buildx_name(self, v: &str) -> String {
        format!("buildx-{v}.darwin-{}", self.go_arch())
    }

    pub fn buildx_url(self, v: &str) -> String {
        format!("https://github.com/docker/buildx/releases/download/{v}/{}", self.buildx_name(v))
    }

    pub fn grype_url(self, v: &str) -> String {
        format!("https://github.com/anchore/grype/releases/download/v{v}/grype_{v}_darwin_{}.tar.gz", self.go_arch())
    }
}

/// Kiri Forge standalone build engine (`kiri-forge`), bundled in Kiri.app
/// and Kiri for Windows (WSL2). Verified against its pinned SHA-256 before unpacking.
pub const FORGE_VERSION: &str = "0.1.1";
pub const FORGE_DARWIN_ARM64: (&str, &str) = (FORGE_VERSION, "4adf4d9d83c18d215920472f382714bd8b70d7d98c65431609eb92343ce8f89d");
pub const FORGE_DARWIN_X86_64: (&str, &str) = (FORGE_VERSION, "a86c30b349ca3e3be6fed2bcbf4f95a0cc464cf5372b0772a74e4b9858a85925");
pub const FORGE_LINUX_AARCH64: (&str, &str) = (FORGE_VERSION, "93c9314e678a431f8c911bfcdd9fd6ad143089292e3d2357b6136debb472bfa9");
pub const FORGE_LINUX_X86_64: (&str, &str) = (FORGE_VERSION, "b8da0457c4dc5a3d794327e71e8974d0600aa0e225f66ed68c28dc590dbf7ae7");

pub fn forge_archive_name(version: &str, pair: &str) -> String {
    format!("kiri-forge-{version}-{pair}.tar.gz")
}

pub fn forge_url(version: &str, pair: &str) -> String {
    format!("https://download.runkiri.com/forge/{version}/{}", forge_archive_name(version, pair))
}

/// The same versions for Linux x86-64, bundled in the `kiri` .deb and .rpm
/// (packaging/linux; `kiri-lite` ships the engine alone). The docker CLI is
/// `docker/docker` inside download.docker.com's static tarball; Compose and
/// buildx are GitHub's asset digests.
pub const LINUX_DOCKER_CLI: (&str, &str) = ("29.9.2", "9ac225999fd5e863f7694c728ef23d480616b1e5639328fa309befd4243d69eb");
pub const LINUX_COMPOSE: (&str, &str) = ("v5.8.0", "b8840f5008c447f41fce0a57ae3adeab42c89b1eb6e6012524bcabbfb4ffbaf6");
pub const LINUX_BUILDX: (&str, &str) = ("v0.38.1", "e25d5cd675092bb5d1d03632fdc46cdf3fede7b514dc5f023a105e00d3ce5ad4");

/// The same versions for Linux arm64, in the arm64 `kiri` .deb and .rpm,
/// from the same places (packaging/linux/fetch-cli.sh).
pub const LINUX_ARM64_DOCKER_CLI: (&str, &str) = ("29.9.2", "873b3e0207857c3b2f28392fb922f3ea6efe37620c16d4d4aaf2fef409c90b73");
pub const LINUX_ARM64_COMPOSE: (&str, &str) = ("v5.8.0", "1a9c918b2fb49b9c87f0018c64b5abd0d30715155e98dc939779fbaee6c414d3");
pub const LINUX_ARM64_BUILDX: (&str, &str) = ("v0.38.1", "3b83b3731916ba433feccaaa689fe5bcdc81c641d92c8e6c2ea865dfa141c97a");

/// Which Linux host or WSL2 distro a download is for: x86-64 or arm64.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LinuxArch {
    X86_64,
    Arm64,
}

impl LinuxArch {
    pub const HOST: LinuxArch = if cfg!(target_arch = "aarch64") { LinuxArch::Arm64 } else { LinuxArch::X86_64 };

    /// docker CLI, Compose, buildx: (version, SHA-256).
    pub fn tools(self) -> [(&'static str, &'static str); 3] {
        match self {
            LinuxArch::X86_64 => [LINUX_DOCKER_CLI, LINUX_COMPOSE, LINUX_BUILDX],
            LinuxArch::Arm64 => [LINUX_ARM64_DOCKER_CLI, LINUX_ARM64_COMPOSE, LINUX_ARM64_BUILDX],
        }
    }

    pub fn docker_arch(self) -> &'static str {
        match self {
            LinuxArch::X86_64 => "x86_64",
            LinuxArch::Arm64 => "aarch64",
        }
    }

    pub fn go_arch(self) -> &'static str {
        match self {
            LinuxArch::X86_64 => "amd64",
            LinuxArch::Arm64 => "arm64",
        }
    }

    pub fn docker_url(self, v: &str) -> String {
        format!("https://download.docker.com/linux/static/stable/{}/docker-{v}.tgz", self.docker_arch())
    }

    pub fn compose_url(self, v: &str) -> String {
        format!("https://github.com/docker/compose/releases/download/{v}/docker-compose-linux-{}", self.docker_arch())
    }

    pub fn buildx_url(self, v: &str) -> String {
        format!("https://github.com/docker/buildx/releases/download/{v}/buildx-{v}.linux-{}", self.go_arch())
    }
}

/// The same versions for Windows x86-64, bundled with kiri-win
/// (`cargo xtask windows`). Compose and buildx are GitHub's asset digests;
/// the docker CLI's zip as download.docker.com served it.
pub const WIN_DOCKER_CLI: (&str, &str) = ("29.9.2", "b2be959bfed1281ddaf665c0972cba9a62ce30c542b6bcce82f055bf8886bc7d");
pub const WIN_COMPOSE: (&str, &str) = ("v5.8.0", "0c2d9245a5f61e8e3cc85009b8b4888fa82fded08239d28bd6da5ca818eda2b2");
pub const WIN_BUILDX: (&str, &str) = ("v0.38.1", "fd2e18501910dd535ea3aa7f69010b3cfdfba0f47aa27674124554386dfa26f3");

/// The static docker CLI for Windows; the binary is `docker/docker.exe` inside.
pub fn win_docker_url(v: &str) -> String {
    format!("https://download.docker.com/win/static/stable/x86_64/docker-{v}.zip")
}

pub fn win_compose_url(v: &str) -> String {
    format!("https://github.com/docker/compose/releases/download/{v}/docker-compose-windows-x86_64.exe")
}

pub fn win_buildx_url(v: &str) -> String {
    format!("https://github.com/docker/buildx/releases/download/{v}/buildx-{v}.windows-amd64.exe")
}

/// The same versions for Windows on Arm (`cargo xtask windows --arch arm64`).
/// Compose and buildx publish arm64 Windows builds (GitHub's asset digests).
/// Docker publishes no arm64 docker.exe (download.docker.com/win/static has
/// x86_64 only), so it is built from docker/cli's own source at the release
/// tag's commit, with Go's toolchain pinned and cgo off: Go builds that way
/// are reproducible on any host, so the result is pinned like a download.
pub const WIN_ARM64_COMPOSE: (&str, &str) = ("v5.8.0", "ec7a100a77d9aedbaa6e2b13a10140729860b58b8d2b6855d8191c52e7dd50fc");
pub const WIN_ARM64_BUILDX: (&str, &str) = ("v0.38.1", "2d4e2e78d7ddf0ea6d63acde7e73599717e94e3f9417edd23d4ffeceef6777fc");

/// docker/cli at tag v29.9.2 (WIN_DOCKER_CLI's version): the commit the
/// tag points at, its committer time (the binary's BuildTime, so the
/// build does not depend on the clock), and the Go docker/cli's Dockerfile
/// names for that tag. The SHA-256 is of docker.exe as `docker_cli_arm64`
/// in xtask builds it.
pub const WIN_ARM64_DOCKER_SRC: DockerSource = DockerSource {
    version: "29.9.2",
    commit: "a82e528901260c8df6073311379eac65f92db204",
    time: "2026-10-20T11:24:07Z",
    go: "go1.26.10",
    sha256: "9b33cfdde61ae604705a045e77a45f126b11240342dee4d7706e82dc462329ec",
};

pub struct DockerSource {
    pub version: &'static str,
    pub commit: &'static str,
    pub time: &'static str,
    pub go: &'static str,
    pub sha256: &'static str,
}

pub const DOCKER_CLI_GIT: &str = "https://github.com/docker/cli";

pub fn win_arm64_compose_url(v: &str) -> String {
    format!("https://github.com/docker/compose/releases/download/{v}/docker-compose-windows-aarch64.exe")
}

pub fn win_arm64_buildx_url(v: &str) -> String {
    format!("https://github.com/docker/buildx/releases/download/{v}/buildx-{v}.windows-arm64.exe")
}

/// Guest ext4 repair and offline resize tools (`e2fsck` and `resize2fs`) and
/// their minimal musl runtime closure from Alpine v3.24, packed into
/// `initramfs.cpio` by `cargo xtask guest` and unlinked once `/var/lib/kiri`
/// is mounted so they take no guest RAM in steady state (#1118).
pub const ALPINE_GUEST_BRANCH: &str = "v3.24";

pub struct GuestApkFile {
    pub apk: &'static str,
    pub sha256: &'static str,
    /// `(member_in_apk, dest_in_initramfs)` pairs to extract with mode 0755.
    pub files: &'static [(&'static str, &'static str)],
}

pub fn alpine_main_apk_url(arch: &str, apk: &str) -> String {
    format!("https://dl-cdn.alpinelinux.org/alpine/{ALPINE_GUEST_BRANCH}/main/{arch}/{apk}")
}

pub const GUEST_FS_TOOLS_AARCH64: &[GuestApkFile] = &[
    GuestApkFile {
        apk: "e2fsprogs-1.47.4-r0.apk",
        sha256: "52fd401e79ce6b0ff7648733ba4de3135083cd0132543534e72106e7ea767a00",
        files: &[("sbin/e2fsck", "sbin/e2fsck")],
    },
    GuestApkFile {
        apk: "e2fsprogs-extra-1.47.4-r0.apk",
        sha256: "70b0a01bf62349263a8f400809c7512e991b7db13dbebbf9b3a1cb3b3d21efcc",
        files: &[("usr/sbin/resize2fs", "sbin/resize2fs")],
    },
    GuestApkFile {
        apk: "e2fsprogs-libs-1.47.4-r0.apk",
        sha256: "52124971ae397d599aadd79263fcd68fc9e271922ccf8185b124f35fe24c60c8",
        files: &[
            ("usr/lib/libext2fs.so.2.4", "usr/lib/libext2fs.so.2"),
            ("usr/lib/libe2p.so.2.3", "usr/lib/libe2p.so.2"),
        ],
    },
    GuestApkFile {
        apk: "libcom_err-1.47.4-r0.apk",
        sha256: "a75b5955ff57046e33fc2842cfe466dc77d8e68305d5c86c6646b38a069490a2",
        files: &[("usr/lib/libcom_err.so.2.1", "usr/lib/libcom_err.so.2")],
    },
    GuestApkFile {
        apk: "libblkid-2.42.3-r1.apk",
        sha256: "9d0f24976c575c53c12526b6e078edf34c980c153bc8e5f1c1053cbece5b8cfa",
        files: &[("usr/lib/libblkid.so.1.1.0", "usr/lib/libblkid.so.1")],
    },
    GuestApkFile {
        apk: "libuuid-2.42.3-r1.apk",
        sha256: "9ce20c7ffe2ccaa7c321893c10564abbca13c3f2edb82f60a35f1f68e004f86c",
        files: &[("usr/lib/libuuid.so.1.3.0", "usr/lib/libuuid.so.1")],
    },
    GuestApkFile {
        apk: "libeconf-0.8.3-r0.apk",
        sha256: "cf0899d49ded0a6891e3cdf1b37887f2ecd77293afe1d8f3cb8937763c83f183",
        files: &[("usr/lib/libeconf.so.0.8.3", "usr/lib/libeconf.so.0")],
    },
    GuestApkFile {
        apk: "musl-1.2.6-r3.apk",
        sha256: "2e17864102278d9049c3a56f1bceed9e8cf287065617e579325123443daed8a5",
        files: &[("lib/ld-musl-aarch64.so.1", "lib/ld-musl-aarch64.so.1")],
    },
];

pub const GUEST_FS_TOOLS_X86_64: &[GuestApkFile] = &[
    GuestApkFile {
        apk: "e2fsprogs-1.47.4-r0.apk",
        sha256: "c7a99a18206827b09f0cfa2373e6f1db0963845ad8468a378a3b99a7e716a0e8",
        files: &[("sbin/e2fsck", "sbin/e2fsck")],
    },
    GuestApkFile {
        apk: "e2fsprogs-extra-1.47.4-r0.apk",
        sha256: "602afe1eaa5838a25a82254a549df0490a4f94ee8bad07443eb36375b609aa5c",
        files: &[("usr/sbin/resize2fs", "sbin/resize2fs")],
    },
    GuestApkFile {
        apk: "e2fsprogs-libs-1.47.4-r0.apk",
        sha256: "2e067395a6981b06cfd2cd3abf0e6c6574f7ef64d02e01f75fc5323d4a337fb9",
        files: &[
            ("usr/lib/libext2fs.so.2.4", "usr/lib/libext2fs.so.2"),
            ("usr/lib/libe2p.so.2.3", "usr/lib/libe2p.so.2"),
        ],
    },
    GuestApkFile {
        apk: "libcom_err-1.47.4-r0.apk",
        sha256: "4723d0fb8e286dc6adb54dd3cdaedcd8db54260f75ee778a5acb4c16922c0f52",
        files: &[("usr/lib/libcom_err.so.2.1", "usr/lib/libcom_err.so.2")],
    },
    GuestApkFile {
        apk: "libblkid-2.42.3-r1.apk",
        sha256: "2512c2bff496ac2b8561a3c814d21d35ce10cda579b3d410f9f96da93a5aaac1",
        files: &[("usr/lib/libblkid.so.1.1.0", "usr/lib/libblkid.so.1")],
    },
    GuestApkFile {
        apk: "libuuid-2.42.3-r1.apk",
        sha256: "8306e5bb577696c9069fe1dfd9e1dcc39d2d481c6a1b0e707fd03c3e21aa6aa2",
        files: &[("usr/lib/libuuid.so.1.3.0", "usr/lib/libuuid.so.1")],
    },
    GuestApkFile {
        apk: "libeconf-0.8.3-r0.apk",
        sha256: "2a791c7957961f830cf31b04f35f814a63afcf633badc9052425ff1cf2f64380",
        files: &[("usr/lib/libeconf.so.0.8.3", "usr/lib/libeconf.so.0")],
    },
    GuestApkFile {
        apk: "musl-1.2.6-r3.apk",
        sha256: "e142255d0fa397f14318996bc10378093dcc069dc3dd1b6818c8f28a789c21da",
        files: &[("lib/ld-musl-x86_64.so.1", "lib/ld-musl-x86_64.so.1")],
    },
];

/// Upstream corresponding source archives bundled by `scripts/ci/kernel-source.sh`
/// for the GPL-2.0 / LGPL-2.1 user-space filesystem tools in `initramfs.cpio`.
pub const E2FSPROGS_SOURCE: (&str, &str) = ("1.47.4", "fd5bf388cbdbe006a3d3b318d983b2948382440acc85a87f1e7d108653e8db0b");
pub const UTIL_LINUX_SOURCE: (&str, &str) = ("2.42.3", "66ac7c0e725278eb2b039e3104f2c91119341d941b41bac7a285c695f940bd57");
