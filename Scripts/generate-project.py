#!/usr/bin/env python3
"""Deterministic dependency-free PBX project generation; no global tooling install."""
import hashlib, json, os, pathlib, plistlib
ROOT = pathlib.Path(__file__).resolve().parent.parent
objects = {}
def ident(s): return hashlib.sha1(s.encode()).hexdigest()[:24].upper()
def obj(key, isa, **props):
    i=ident(key); objects[i]={'isa':isa, **props}; return i
def ref(path, kind): return obj('file:'+path,'PBXFileReference',path=path,sourceTree='<group>',lastKnownFileType=kind)
def build(key, file, **kwargs): return obj('build:'+key,'PBXBuildFile',fileRef=file,**kwargs)
def configs(key, settings):
    cs=[]
    for name in ['Debug','Release']:
        common={'SWIFT_ACTIVE_COMPILATION_CONDITIONS':'DEBUG' if name=='Debug' else '', 'SWIFT_OPTIMIZATION_LEVEL':'-Onone' if name=='Debug' else '-O', **settings}
        cs.append(obj(key+name,'XCBuildConfiguration',name=name,buildSettings=common))
    return obj(key+'configs','XCConfigurationList',buildConfigurations=cs,defaultConfigurationIsVisible=0,defaultConfigurationName='Debug')
def phase(key, kind, files, **kwargs): return obj(key,kind,buildActionMask=2147483647,files=files,runOnlyForDeploymentPostprocessing=0,**kwargs)
shared=['Shared/Resolver.swift','Shared/DNSMessage.swift','Shared/UDPPacket.swift','Shared/EgressPolicy.swift','Shared/IPv6Probe.swift','Shared/VerificationDNS.swift','Shared/FilterEngine.swift','Shared/FilterStore.swift','Shared/QueryStats.swift','ResolverBridge/ResolverBridge.c','ResolverBridge/NAT64.c']
lwipRoot='Vendor/lwip-STABLE-2_2_1_RELEASE/src/'
tcp=['TCPBridge/TCPBridge.c']+[str(x.relative_to(ROOT)) for folder in ['core','core/ipv4','core/ipv6'] for x in sorted((ROOT/lwipRoot/folder).glob('*.c'))]
paths=shared+tcp+['App/Filters.swift','App/Settings.swift','App/Tips.swift','App/Verification.swift','App/PocketDNSApp.swift','PacketTunnel/PacketTunnelProvider.swift']
refs={p:ref(p,'sourcecode.c.c' if p.endswith('.c') else 'sourcecode.swift') for p in paths}
keyref=ref('Vendor/root.key','text')
notices=ref('Vendor/Notices','folder')
assets=ref('App/Assets.xcassets','folder.assetcatalog')
header=ref('ResolverBridge/ResolverBridge.h','sourcecode.c.h')
appProduct=obj('product-app','PBXFileReference',explicitFileType='wrapper.application',path='PocketDNS.app',sourceTree='BUILT_PRODUCTS_DIR',includeInIndex=0)
extProduct=obj('product-ext','PBXFileReference',explicitFileType='wrapper.app-extension',path='PacketTunnel.appex',sourceTree='BUILT_PRODUCTS_DIR',includeInIndex=0)
products=obj('products','PBXGroup',children=[appProduct,extProduct],name='Products',sourceTree='<group>')
framework=ref('System/Library/Frameworks/NetworkExtension.framework','wrapper.framework')
objects[framework]['sourceTree']='SDKROOT'
main=obj('main-group','PBXGroup',children=list(refs.values())+[ref('Tests/Coffee.storekit','text.json'),header,keyref,notices,assets,framework,products],sourceTree='<group>')
common={
 'SDKROOT':'iphoneos','SUPPORTED_PLATFORMS':'iphoneos iphonesimulator','IPHONEOS_DEPLOYMENT_TARGET':'17.0',
 'SWIFT_VERSION':'5.0','CLANG_ENABLE_MODULES':'YES','CODE_SIGN_STYLE':'Automatic',
 'CURRENT_PROJECT_VERSION':'31','MARKETING_VERSION':'0.6.0','TARGETED_DEVICE_FAMILY':'1,2',
 'HEADER_SEARCH_PATHS':['$(inherited)','$(SRCROOT)/ResolverBridge','$(SRCROOT)/TCPBridge','$(SRCROOT)/Vendor/lwip-STABLE-2_2_1_RELEASE/src/include','$(SRCROOT)/Vendor/$(PLATFORM_NAME)/include'],
 'LIBRARY_SEARCH_PATHS':['$(inherited)','$(SRCROOT)/Vendor/$(PLATFORM_NAME)/lib'],
 'OTHER_LDFLAGS':['$(inherited)','-lunbound','-lssl','-lcrypto','-lexpat'],
 'SWIFT_OBJC_BRIDGING_HEADER':'ResolverBridge/ResolverBridge.h',
 'ENABLE_USER_SCRIPT_SANDBOXING':'YES', 'ENABLE_BITCODE':'NO',
}
# The signing team stays out of the repo; set DEVELOPMENT_TEAM locally to keep it when regenerating.
if os.environ.get('DEVELOPMENT_TEAM'): common['DEVELOPMENT_TEAM']=os.environ['DEVELOPMENT_TEAM']
extID=ident('target-ext'); appID=ident('target-app'); projectID=ident('project')
proxy=obj('ext-proxy','PBXContainerItemProxy',containerPortal=projectID,proxyType=1,remoteGlobalIDString=extID,remoteInfo='PacketTunnel')
dep=obj('ext-dependency','PBXTargetDependency',target=extID,targetProxy=proxy)
for name, tid, product, specific, bundle, info in [
 ('PocketDNS',appID,appProduct,['App/PocketDNSApp.swift','App/Verification.swift','App/Filters.swift','App/Settings.swift','App/Tips.swift'],'local.pocketdns.app','App/Info.plist'),
 ('PacketTunnel',extID,extProduct,['PacketTunnel/PacketTunnelProvider.swift'],'local.pocketdns.app.tunnel','PacketTunnel/Info.plist')]:
    settings={**common,'PRODUCT_BUNDLE_IDENTIFIER':bundle,'PRODUCT_NAME':'$(TARGET_NAME)','INFOPLIST_FILE':info,
              'CODE_SIGN_ENTITLEMENTS':('App' if name=='PocketDNS' else 'PacketTunnel')+'/Entitlements.plist'}
    if name=='PocketDNS': settings['ASSETCATALOG_COMPILER_APPICON_NAME']='AppIcon'
    if name=='PacketTunnel': settings.update(APPLICATION_EXTENSION_API_ONLY='YES',SKIP_INSTALL='YES')
    phases=[phase(name+'sources','PBXSourcesBuildPhase',[build(name+p,refs[p]) for p in shared+specific+(tcp if name=='PacketTunnel' else [])]),
            phase(name+'frameworks','PBXFrameworksBuildPhase',[build(name+'framework',framework)]),
            phase(name+'resources','PBXResourcesBuildPhase',[build(name+'root',keyref), build(name+'notices',notices)]+([build(name+'assets',assets)] if name=='PocketDNS' else []))]
    if name=='PocketDNS':
        phases.append(phase('embed','PBXCopyFilesBuildPhase',[build('embedext',extProduct,settings={'ATTRIBUTES':['RemoveHeadersOnCopy']})],dstPath='',dstSubfolderSpec=13,name='Embed App Extensions'))
    objects[tid]={'isa':'PBXNativeTarget','name':name,'productName':name,'productReference':product,
                  'productType':'com.apple.product-type.application' if name=='PocketDNS' else 'com.apple.product-type.app-extension',
                  'buildConfigurationList':configs(name,settings),'buildPhases':phases,'buildRules':[],'dependencies':[dep] if name=='PocketDNS' else []}
objects[projectID]={'isa':'PBXProject','attributes':{'LastUpgradeCheck':'1600','BuildIndependentTargetsInParallel':'YES'},
 'buildConfigurationList':configs('project',{'CLANG_ENABLE_OBJC_ARC':'YES'}),'compatibilityVersion':'Xcode 14.0',
 'developmentRegion':'en','knownRegions':['en','Base'],'mainGroup':main,'productRefGroup':products,
 'projectDirPath':'','projectRoot':'','targets':[appID,extID]}
def encode(v,level=0):
    if isinstance(v,dict): return '{\n'+''.join('\t'*(level+1)+json.dumps(k)+' = '+encode(x,level+1)+';\n' for k,x in v.items())+'\t'*level+'}'
    if isinstance(v,list): return '( '+', '.join(encode(x,level) for x in v)+' )'
    if isinstance(v,int): return str(v)
    return json.dumps(v)
project=ROOT/'PocketDNS.xcodeproj'; project.mkdir(exist_ok=True)
(project/'project.pbxproj').write_text('// !$*UTF8*$!\n'+encode({'archiveVersion':1,'classes':{},'objectVersion':56,'objects':objects,'rootObject':projectID})+'\n')
for folder in ['App','PacketTunnel']:
    info={'CFBundleIdentifier':'$(PRODUCT_BUNDLE_IDENTIFIER)','CFBundleExecutable':'$(EXECUTABLE_NAME)','CFBundleName':'$(PRODUCT_NAME)',
          'CFBundleShortVersionString':'$(MARKETING_VERSION)','CFBundleVersion':'$(CURRENT_PROJECT_VERSION)',
          'CFBundlePackageType':'APPL' if folder=='App' else 'XPC!'}
    if folder=='App': info.update(CFBundleDisplayName='Pocket DNS',ITSAppUsesNonExemptEncryption=False,UILaunchScreen={},UIRequiresFullScreen=True,UIApplicationSceneManifest={'UIApplicationSupportsMultipleScenes':False},UISupportedInterfaceOrientations=['UIInterfaceOrientationPortrait'])
    else:
        info['CFBundleDisplayName']='Pocket DNS'
        info['NSExtension']={'NSExtensionPointIdentifier':'com.apple.networkextension.packet-tunnel','NSExtensionPrincipalClass':'$(PRODUCT_MODULE_NAME).PacketTunnelProvider'}
    (ROOT/folder/'Info.plist').write_bytes(plistlib.dumps(info))
    (ROOT/folder/'Entitlements.plist').write_bytes(plistlib.dumps({'com.apple.developer.networking.networkextension':['packet-tunnel-provider'],'com.apple.security.application-groups':['group.local.pocketdns']}))
print(project)
