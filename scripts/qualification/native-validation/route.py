#!/usr/bin/env python3
"""Create a source-bound route for the fixed W07/W08 qualification graph."""
import argparse
import json
import os
from pathlib import Path
import stat
import subprocess
import sys

import build as B


def existing_ref(path, expected_sha, code):
    B.need(B.digest(expected_sha), code+'_SHA256')
    row={'path':str(path),'sha256':expected_sha}
    B.read_ref(row)
    return row


def write_archive(path, raw):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o400)
    with os.fdopen(fd,'wb') as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    path.chmod(0o400)
    B.need(B.file_hash(path)==B.sha(raw),'SOURCE_ARCHIVE_READBACK')
    return {'path':str(path),'sha256':B.sha(raw)}


def create(args):
    B.configure(args.checkout,args.support,args.output,args.target_dir,
        args.artifact_w07,args.artifact_w08,args.candidate_w07,args.candidate_w08,
        source_review=args.source_review,source_review_sha256=args.source_review_sha256,
        external_manifest=args.external_manifest,
        external_manifest_sha256=args.external_manifest_sha256,
        guard_candidate=args.guard_candidate,
        guard_candidate_sha256=args.guard_candidate_sha256,cargo=args.cargo,
        source_view_binding=args.source_view_binding,
        source_view_binding_sha256=args.source_view_binding_sha256)

    B.need(not B.EVIDENCE.exists() and not B.EVIDENCE.is_symlink(),'OUTPUT_CREATE_ONLY')
    B.need(B.EVIDENCE.parent==B.S and B.S.is_dir(),'OUTPUT_PARENT')
    B.need(B.TARGET.is_dir() and B.TARGET.resolve(strict=True)==B.TARGET,'REUSABLE_TARGET_REQUIRED')
    target_stat=B.TARGET.stat()
    B.need(target_stat.st_uid==os.getuid() and stat.S_IMODE(target_stat.st_mode)==0o700,
           'PRIVATE_REUSABLE_TARGET_REQUIRED')
    B.private_parent(B.TARGET.parent)
    B.private_parent(B.ARTIFACT.parent)
    B.private_parent(B.ARTIFACT_W07.parent)
    B.need(len({B.ARTIFACT,B.ARTIFACT_W07,B.CANDIDATE,B.CANDIDATE_W07})==4,
           'DISTINCT_OUTPUT_ROOTS')
    for path in (B.ARTIFACT,B.ARTIFACT_W07,B.CANDIDATE,B.CANDIDATE_W07,
                 B.ROUTE,B.ARCHIVE_COMMITTED,B.ARCHIVE_OPERATIONAL):
        B.need(not path.exists() and not path.is_symlink(),'OUTPUT_PATH_CREATE_ONLY')

    source_review_ref=existing_ref(B.SOURCE_REVIEW,B.SOURCE_REVIEW_SHA,'SOURCE_REVIEW')
    review=B.read_ref(source_review_ref)
    external_ref=existing_ref(B.EXTERNAL_MANIFEST,B.EXTERNAL_MANIFEST_SHA,'EXTERNAL_MANIFEST')
    manifest=B.read_ref(external_ref)
    B.need(type(manifest.get('retained_images')) is dict,'EXTERNAL_MANIFEST_IMAGES')
    external={name:manifest['retained_images'][name] for name in ('engine','helper','engine_guard')}
    for role,row in external.items():
        B.need(B.ref(row['path'])==row,'EXTERNAL_ORIGINAL_'+role)
    guard_ref=existing_ref(B.GUARD_PATH,B.GUARD_SHA,'GUARD_CANDIDATE')

    commit=B.git('rev-parse','HEAD').decode().strip()
    tree=B.git('rev-parse','HEAD^{tree}').decode().strip()
    B.need(len(commit)==40 and len(tree)==40,'SOURCE_ID_FORMAT')
    identity,committed,indexed,agents,staged_patch,worktree_patch=B.current_source_identity()
    raw=B.git('archive','--format=tar',commit)
    source_map=B.archive_map(raw)
    source_map_sha=B.sha(B.encoded(source_map))
    B.need(review.get('schema')=='cec-current-source-review-v1'
           and review.get('source_commit')==commit and review.get('source_tree')==tree
           and review.get('source_map_sha256')==source_map_sha
           and type(review.get('review_result')) is str and review['review_result'].startswith('PASS:')
           and type(review.get('primary_review')) is str and review['primary_review'].startswith('PASS:'),
           'CURRENT_SOURCE_REVIEW_REQUIRED')
    B.need(B.REQUIRED_COMBINED_PATHS<=set(source_map),'FINAL_COMBINED_SOURCE_REQUIRED')
    B.need(source_map.get('AGENTS.md')==B.sha(committed)==B.sha(indexed)==B.sha(agents)
           and staged_patch==worktree_patch==b'' and identity['status']=='',
           'CLEAN_SOURCE_IDENTITY_REQUIRED')
    operational={name:B.file_hash(B.R/name) for name in sorted(source_map)}
    B.need(operational==source_map,'CLEAN_SOURCE_MAP_REQUIRED')
    tracked=B.git('ls-files','-z').decode().rstrip('\0').split('\0')
    B.need(len(tracked)==len(source_map) and set(tracked)==set(source_map)
           and 1<=len(source_map)<=1024,'FULL_SOURCE_CENSUS')

    B.EVIDENCE.mkdir(mode=0o700)
    st=B.EVIDENCE.lstat()
    B.need(stat.S_ISDIR(st.st_mode) and st.st_uid==os.getuid()
           and stat.S_IMODE(st.st_mode)==0o700,'PRIVATE_OUTPUT_ROOT')
    committed_archive=write_archive(B.ARCHIVE_COMMITTED,raw)
    operational_archive=write_archive(B.ARCHIVE_OPERATIONAL,raw)
    value={'schema':'cec-w07-w08-successor-route-v1','source_root':str(B.R),
        'source_commit':commit,'source_tree':tree,'source_count':len(source_map),
        'source_sha256':source_map,'source_map_sha256':source_map_sha,
        'source_archive':committed_archive,'operational_source_sha256':operational,
        'operational_archive':operational_archive,'overlay_paths':[],
        'target':str(B.TARGET),'artifact_root':str(B.ARTIFACT),
        'artifact_root_w07':str(B.ARTIFACT_W07),'candidate_root':str(B.CANDIDATE),
        'candidate_root_w07':str(B.CANDIDATE_W07),'stage_evidence_root':str(B.STAGE_EVIDENCE),
        'external_images':external,'source_identity':identity,
        'external_manifest':{'path':external_ref['path'],'sha256':external_ref['sha256']},
        'guard_candidate':{'path':guard_ref['path'],'sha256':guard_ref['sha256']},
        'source_review':source_review_ref,
        'toolchain':{'version':B.TOOLCHAIN_VERSION,'cargo':str(B.CARGO),
            'rustc':str(B.TOOLROOT/'rustc'),'rustdoc':str(B.TOOLROOT/'rustdoc'),
            'clang':str(B.CLANG)},
        'resources':{'cpus':'0-3','memory_gib':16,'cargo_jobs':4,'rayon_threads':2}}
    if B.SOURCE_VIEW_REFERENCE is not None:
        value.update(schema=B.ROUTE_V2,source_view=B.SOURCE_VIEW_REFERENCE)
    B.route_shape(value)
    source_snapshot=B.source_check(value)
    result=B.write_new(B.ROUTE,value)
    B.need(B.source_check(value)==source_snapshot,'SOURCE_DRIFT_DURING_ROUTE')
    for row in (value['source_review'],value['external_manifest'],value['guard_candidate']):
        B.read_ref(row)
    print(json.dumps({'route':result,'state':'REQUIRES_PRIMARY_ROUTE_REVIEW_AND_PIN',
        'source_count':len(source_map),'source_map_sha256':source_map_sha,
        'target':str(B.TARGET),'candidate_w07':str(B.CANDIDATE_W07),
        'candidate_w08':str(B.CANDIDATE)},sort_keys=True),flush=True)


def parser():
    result=argparse.ArgumentParser(description=__doc__)
    sub=result.add_subparsers(dest='action',required=True)
    command=sub.add_parser('create',help='create a new route and exact source archives')
    command.add_argument('--checkout',type=Path,required=True)
    command.add_argument('--support',type=Path,required=True)
    command.add_argument('--output',type=Path,required=True,
                         help='new private directory under support/evidence')
    command.add_argument('--target-dir',type=Path,required=True,
                         help='existing compatible Cargo target directory')
    command.add_argument('--artifact-w07',type=Path,required=True)
    command.add_argument('--artifact-w08',type=Path,required=True)
    command.add_argument('--candidate-w07',type=Path,required=True)
    command.add_argument('--candidate-w08',type=Path,required=True)
    command.add_argument('--source-review',type=Path,required=True)
    command.add_argument('--source-review-sha256',required=True)
    command.add_argument('--external-manifest',type=Path,required=True)
    command.add_argument('--external-manifest-sha256',required=True)
    command.add_argument('--guard-candidate',type=Path,required=True)
    command.add_argument('--guard-candidate-sha256',required=True)
    command.add_argument('--source-view-binding',type=Path)
    command.add_argument('--source-view-binding-sha256')
    command.add_argument('--cargo',type=Path,help='selected Cargo executable; defaults to rustup toolchain in the checkout')
    return result


def main():
    args=parser().parse_args()
    create(args)


if __name__=='__main__':
    try:
        main()
    except (OSError,ValueError,KeyError,IndexError,subprocess.SubprocessError) as error:
        print(str(error) or type(error).__name__,file=sys.stderr)
        raise SystemExit(1)
