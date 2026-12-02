//! Email bodies too big for one MongoDB document (#930).
//!
//! A message is stored as one document of the `emails` collection, its body
//! (the MIME text, attachments in base64 included) inline. MongoDB refuses a
//! document over 16 MiB: a mail with ~12 MiB of attachments was answered
//! "554 Transaction failed". Above `inline_max()` bytes, the body goes to the
//! GridFS bucket `email_bodies`; the document keeps an empty `body`, the id of
//! the file (`body_ref`) and its size (`body_size`). A single message read
//! (`fetch_email`, `find_email`) puts the body back; the lists do not, their
//! preview is empty for such a message. A file is deleted with the last
//! document that refers to it.
use super::MongoDatabaseAdapter;
use futures_util::io::{AsyncReadExt, AsyncWriteExt};
use futures_util::TryStreamExt;
use mongodb::bson::{doc, Bson, Document};
use mongodb::error::Result;
use mongodb::options::GridFsBucketOptions;

#[path = "email_bodies_pure.rs"]
mod pure;
pub(super) use pure::{body_ref, needs_external, externalized, BODY_REF, BUCKET};

impl MongoDatabaseAdapter {
    fn body_bucket(&self) -> mongodb::gridfs::GridFsBucket {
        let options = GridFsBucketOptions::builder().bucket_name(BUCKET.to_string()).build();
        self.client.database(&Self::database_name()).gridfs_bucket(options)
    }

    /// Moves the body out when it is too big; the document unchanged otherwise.
    pub(super) async fn store_body_if_large(&self, document: Document, email_id: &str, body: &str) -> Result<Document> {
        if !needs_external(body) {
            return Ok(document);
        }
        let mut upload = self.body_bucket().open_upload_stream(email_id).await?;
        upload.write_all(body.as_bytes()).await?;
        upload.close().await?;
        let id = upload.id().clone();
        Ok(externalized(document, id, body.len()))
    }

    /// Puts the body back into a document whose body was moved out.
    pub(super) async fn load_body(&self, mut document: Document) -> Result<Document> {
        if let Some(id) = body_ref(&document) {
            let mut download = self.body_bucket().open_download_stream(id).await?;
            let mut bytes = Vec::new();
            download.read_to_end(&mut bytes).await?;
            document.insert("body", String::from_utf8_lossy(&bytes).into_owned());
        }
        Ok(document)
    }

    /// The files of the documents matching FILTER, before they are deleted.
    pub async fn body_refs(&self, filter: Document) -> Result<Vec<Bson>> {
        let collection = self.client.database(&Self::database_name()).collection::<Document>("emails");
        let mut cursor = collection.find(filter).projection(doc! { BODY_REF: 1 }).await?;
        let mut refs = Vec::new();
        while let Some(document) = cursor.try_next().await? {
            refs.extend(body_ref(&document));
        }
        Ok(refs)
    }

    /// Deletes the files no document refers to any more (a copy shares it).
    pub async fn delete_unreferenced_bodies(&self, refs: Vec<Bson>) -> Result<()> {
        let collection = self.client.database(&Self::database_name()).collection::<Document>("emails");
        for id in refs {
            if collection.count_documents(doc! { BODY_REF: id.clone() }).await? == 0 {
                self.body_bucket().delete(id).await?;
            }
        }
        Ok(())
    }
}
