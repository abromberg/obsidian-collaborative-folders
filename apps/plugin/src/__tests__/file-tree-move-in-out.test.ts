import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'fs'
import path from 'path'

const FILE_TREE_SYNC = path.resolve(process.cwd(), 'src/collab/file-tree-sync.ts')
const WATCHER = path.resolve(process.cwd(), 'src/collab/file-watcher.ts')

test('moving a folder into the shared folder scans its subtree', () => {
  const watcher = fs.readFileSync(WATCHER, 'utf8')

  // The moved-in branch must not stop at registering the folder itself:
  // contained files have to be picked up by an explicit subtree scan.
  assert.equal(watcher.includes('void this.scanLocalFolder(file)'), true)
  assert.equal(watcher.includes('private async scanLocalFolder(root?: TFolder): Promise<void>'), true)
})

test('files entering the shared folder with existing content are seeded', () => {
  const watcher = fs.readFileSync(WATCHER, 'utf8')

  // onLocalCreate must seed existing on-disk content into the Yjs doc,
  // otherwise moved-in notes sync as empty files (title without content).
  assert.equal(
    watcher.includes('private async seedCrdtFromDisk(file: TFile, fileId: string, relativePath: string): Promise<void>'),
    true
  )
  const createHandler = watcher.slice(watcher.indexOf('onLocalCreate(file: TAbstractFile)'))
  assert.equal(createHandler.includes('void this.seedCrdtFromDisk(file, entry.fileId, relativePath)'), true)
})

test('moving a folder out of the shared folder removes its subtree', () => {
  const fileTreeSync = fs.readFileSync(FILE_TREE_SYNC, 'utf8')
  const watcher = fs.readFileSync(WATCHER, 'utf8')

  assert.equal(fileTreeSync.includes('removeSubtree(dir: string): void'), true)
  assert.equal(fileTreeSync.includes('relativePath.startsWith(prefix)'), true)

  assert.equal(watcher.includes('this.fileTree.removeSubtree(oldRelative)'), true)
})
