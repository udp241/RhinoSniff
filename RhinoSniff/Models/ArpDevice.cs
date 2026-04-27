using System.Collections.Generic;
using System.Net;
using System.Net.NetworkInformation;

namespace RhinoSniff.Models;


public class ArpTarget
{
    public IPAddress Ip { get; set; }
    public PhysicalAddress Mac { get; set; }
}

public struct ArpDevice
{
    public bool IsNullRouted { init; get; }

    public IPAddress SourceLocalAddress { init; get; }

    public PhysicalAddress SourcePhysicalAddress { init; get; }


    public IPAddress TargetLocalAddress { get; init; }

    public PhysicalAddress TargetPhysicalAddress { init; get; }


    public List<ArpTarget> Targets { get; init; }
}