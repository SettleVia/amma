// © 2026 SettleVIA Inc.
// SPDX-License-Identifier: Apache-2.0

package ammav07

import (
	"context"
	"fmt"
	"path/filepath"

	"github.com/bufbuild/protocompile"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"
)

// Package is the protobuf package and CEL container of this AMMA version.
const Package = "amma.v0_7"

// MessageTypeResolver finds the Go type that makes messages of a given name: protoregistry.GlobalTypes for
// generated code, or a dynamicpb.Types for dynamic messages.
type MessageTypeResolver interface {
	FindMessageByName(protoreflect.FullName) (protoreflect.MessageType, error)
}

// Types is the protobuf schema an Engine works with: the amma.v0_7 file descriptor, and the resolver that
// makes its messages. It is immutable.
type Types struct {
	file     protoreflect.FileDescriptor
	resolver MessageTypeResolver
	funds    protoreflect.MessageType
	rate     protoreflect.MessageType
}

// NewTypes builds Types from a file descriptor and the resolver for its message types. Use
// protoregistry.GlobalTypes with Go types generated from amma-v0.7.proto, after checking the generated
// descriptor with CheckDescriptor.
func NewTypes(file protoreflect.FileDescriptor, resolver MessageTypeResolver) (*Types, error) {
	if string(file.Package()) != Package {
		return nil, fmt.Errorf("proto package is %s, want %s", file.Package(), Package)
	}
	t := &Types{file: file, resolver: resolver}
	var err error
	if t.funds, err = resolver.FindMessageByName(Package + ".Funds"); err != nil {
		return nil, err
	}
	if t.rate, err = resolver.FindMessageByName(Package + ".Rate"); err != nil {
		return nil, err
	}
	return t, nil
}

// DynamicTypes builds Types whose messages are dynamic messages of the given descriptor.
func DynamicTypes(file protoreflect.FileDescriptor) (*Types, error) {
	files := new(protoregistry.Files)
	if err := files.RegisterFile(file); err != nil {
		return nil, err
	}
	return NewTypes(file, dynamicpb.NewTypes(files))
}

// LoadProto compiles a .proto file, such as the published amma-v0.7.proto, into a file descriptor.
func LoadProto(path string) (protoreflect.FileDescriptor, error) {
	c := protocompile.Compiler{Resolver: protocompile.WithStandardImports(&protocompile.SourceResolver{ImportPaths: []string{filepath.Dir(path)}})}
	files, err := c.Compile(context.Background(), filepath.Base(path))
	if err != nil {
		return nil, err
	}
	return files[0], nil
}

// File returns the amma.v0_7 file descriptor.
func (t *Types) File() protoreflect.FileDescriptor { return t.file }

// Message returns the descriptor of a message of this package, by its short name.
func (t *Types) Message(name string) protoreflect.MessageDescriptor {
	return t.file.Messages().ByName(protoreflect.Name(name))
}

// New makes an empty message of this package, by its short name.
func (t *Types) New(name string) (protoreflect.Message, error) {
	mt, err := t.resolver.FindMessageByName(protoreflect.FullName(Package + "." + name))
	if err != nil {
		return nil, err
	}
	return mt.New(), nil
}

// CheckDescriptor reports whether the descriptor an implementation uses, for example one from generated Go
// code, defines exactly what the published .proto defines: the same messages, fields, numbers, types and
// options. Source locations are ignored.
func CheckDescriptor(published, used protoreflect.FileDescriptor) error {
	strip := func(fd protoreflect.FileDescriptor) *descriptorpb.FileDescriptorProto {
		p := protodesc.ToFileDescriptorProto(fd)
		p.SourceCodeInfo = nil
		return p
	}
	a, b := strip(published), strip(used)
	if a.GetPackage() != b.GetPackage() {
		return fmt.Errorf("package %s, published %s", b.GetPackage(), a.GetPackage())
	}
	// The file name may differ with the build layout; everything else must match.
	b.Name = a.Name
	if !proto.Equal(a, b) {
		return fmt.Errorf("descriptor of %s differs from the published %s", used.Path(), published.Path())
	}
	return nil
}
