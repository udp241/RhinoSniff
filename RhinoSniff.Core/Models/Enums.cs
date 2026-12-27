namespace RhinoSniff.Core.Models;

public enum FilterProtocol { Both, Udp, Tcp }

public enum FilterAction { Highlight, Discard }

public enum FilterCategory { NA, Server, P2P, Universal }

public enum FilterPlatform
{
    Universal,
    PC,
    PlayStation,
    Xbox,
    Mobile,
    Android,
    iOS,
    Server,
    PS3,
    PS4,
    PS5,
    Xbox360,
    XboxOne,
    XboxSeriesX
}

public enum IspFilterBehavior { Hide, Dim }

public enum ColorType
{
    Default,
    Accent,
    Red,
    Yellow,
    Cyan,
    Blue,
    Teal,
    Pink,
    Custom
}

public enum UserFilterSource { Local, Cloud }

public enum UserFilterConnectionType { None, Matchmaking, Party, Session }

public enum FilterPreset
{
    None,
    TCP,
    UDP,
    PSNParty,
    XboxPartyBETA,
    Discord,
    Fortnite,
    ApexLegends,
    PUBG,
    CallOfDuty,
    Valorant,
    RainbowSixSiege,
    CSGO,
    Overwatch,
    Battlefield,
    Halo,
    Destiny,
    GTAOnline,
    RDR2Online,
    Rust,
    ARK,
    DayZ,
    Minecraft,
    RocketLeague,
    FIFA,
    NBA2K,
    DeadByDaylight,
    SeaOfThieves,
    RecRoom,
    Tekken,
    MortalKombat,
    uTorrent,
    GenericTorrentClient,
    GTAVConsole,
    Custom
}

public enum PingMode { Icmp, Tcp, Udp }

public enum ScanProtocol { Tcp, Udp }
